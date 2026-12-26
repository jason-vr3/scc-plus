"""Read-only network check for a card's switch receipts, with opt-in single delivery."""

import argparse
import getpass
import os
import re
import sys
from http.client import HTTPException
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.esim_network import NetworkError, preflight
from scripts.compare_esim import ComparisonError, _last4, _request, _select_module, admin_session, compare


def _host(value):
    # Only a known destination provided by the operator may be probed.
    name, sep, port = value.lower().partition(":")
    if (not 1 < len(name) <= 253 or "." not in name
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                   for part in name.split("."))
            or sep and not (re.fullmatch("[0-9]{1,5}", port) and 1 <= int(port) <= 65535)):
        raise argparse.ArgumentTypeError("请输入回执服务器域名，可附端口号")
    return name if not sep or int(port) == 443 else f"{name}:{int(port)}"


def _cafile(config):
    # Read configuration without loading ConfigManager (which can persist migrations).
    custom = os.getenv("LPAC_HTTP_TRUST_STORE")
    if custom:
        path = Path(custom)
    else:
        cfg = yaml.safe_load(config.read_text(encoding="utf-8"))
        directory = cfg.get("data_dir") or "./data"
        base = config.absolute().parent
        if not (base.name == "data" and directory in ("data", "./data")):
            base = base / directory
        path = base / "esim-ca-bundle.pem"
    if not path.is_file():
        raise ComparisonError("未找到合并 CA 证书，请检查服务及数据目录。")
    return str(path.resolve())


def _read(session, imei, args):
    data = _request(*session, "/api/esim/compare", {"module": imei}).get("data")
    view = compare(data, args.eid_last4, args.expect_count, quiet=True)
    if data.get("engine") not in ("lpac", "libeuicc") or type(data.get("dns_fallback")) is not bool:
        raise ComparisonError("未取得运行中服务的引擎和 DNS 策略，请核对版本。")
    matches = [iccid for iccid in view["Profile 列表或状态"] if iccid.endswith(args.iccid_last4)]
    if len(matches) != 1:
        raise ComparisonError("ICCID 末四没有匹配到唯一的现有 Profile。")
    targets = {}
    by_seq = {r["seq"]: r for r in data["lpac"]["notification_items"]}
    allowed = {args.expect_host}
    if ":" not in args.expect_host:
        allowed.add(args.expect_host + ":443")
    for row in data["libeuicc"]["notification_items"]:
        seq, op = row["seq"], row["operation"]
        if op not in ("disable", "enable") or row["iccid_tail"] != "***" + args.iccid_last4:
            continue
        host = row.get("host")
        peer = by_seq[seq]
        if (row.get("profile_match") is not True or peer.get("profile_match") is not True
                or not isinstance(host, str) or peer.get("host") != host or host not in allowed):
            raise ComparisonError("切卡回执的完整 ICCID 或服务器与预期不符，已停止。")
        targets[seq] = dict(operation=op, iccid=matches[0], host=host)
    print(f"双引擎一致，当前引擎 {data['engine']}，Profile {len(view['Profile 列表或状态'])} 个，"
          f"卡内待发 {len(view['回执'])} 条，选中 {len(targets)} 条。")
    for seq, row in sorted(targets.items()):
        print(f"序号 {seq}  {row['operation']}  ICCID 末四 {args.iccid_last4}  {row['host']}")
    return view, targets, data["engine"], data["dns_fallback"]


def _deliver(session, imei, args, before, targets):
    seq = args.send_seq
    body = dict(module=imei, eid=before["EID"], aid=before["AID"], target_seq=seq,
                max_items=1, expected_notification=targets[seq])
    print(f"这会将序号 {seq} 的真实回执提交给运营商，确认送达后尝试从卡内移除该条回执。")
    if input(f"输入 SEND {seq} 确认，直接回车取消 ") != f"SEND {seq}":
        raise ComparisonError("已取消，未发送回执。")

    # Never retry an ambiguous POST. Even if its HTTP reply was lost, read the queue again.
    result = {}
    try:
        result = _request(*session, "/api/esim/notifications/sync", body)
    except (ComparisonError, OSError, HTTPException, ValueError, KeyboardInterrupt):
        print("未取得明确的送达确认，正在重新读卡。", file=sys.stderr)
    try:
        after, pending, _, _ = _read(session, imei, args)
    except (ComparisonError, OSError, HTTPException, ValueError, TypeError, KeyboardInterrupt):
        raise ComparisonError("已尝试发送，读回失败。请只读核实卡片及日志，勿直接重发。") from None
    if any(before[key] != after[key] for key in ("EID", "AID", "Profile 列表或状态")):
        raise ComparisonError("提交前后的卡片或 Profile 状态不同，请手动核实，勿直接重发。")
    if (result.get("target_sent") is not True or result.get("target_observed") is not True
            or result.get("status") != "sent"):
        state = "仍在卡内" if seq in after["回执"] else "已不在卡内"
        raise ComparisonError(f"序号 {seq} {state}，送达未确认，请核对服务日志，勿直接重发。")
    if result.get("remove_pending") or result.get("removed") != 1 or seq in after["回执"]:
        raise ComparisonError("服务已确认送达，但无法确认卡内清理完成，勿重发。")
    if (after["回执"] != {k: v for k, v in before["回执"].items() if k != seq}
            or pending != {k: v for k, v in targets.items() if k != seq}):
        raise ComparisonError("目标回执已送达，但其他回执出现变化，请先核实，暂停后续操作。")
    print(f"序号 {seq} 已确认送达，双引擎核实已从卡内移除，其他回执序号及 Profile 状态未变化。")


def main(argv=None):
    parser = argparse.ArgumentParser(description="默认只读核对切卡回执和服务器连通性", allow_abbrev=False)
    parser.add_argument("--config", type=Path, default=ROOT / "config.yaml")
    for field in ("imei", "eid", "iccid"):
        parser.add_argument(f"--{field}-last4", required=True, type=_last4, help=f"{field.upper()} 末四")
    parser.add_argument("--expect-count", type=int, help="预期 Profile 总数")
    parser.add_argument("--expect-host", type=_host, required=True, help="已知回执域名，可附端口号")
    parser.add_argument("--send-seq", action="append", type=int, help="实际发送指定序号，需交互确认")
    parser.add_argument("--expect-op", choices=("enable", "disable"), help="发送时必须指定预期操作")
    args = parser.parse_args(argv)
    if (args.send_seq is None) != (args.expect_op is None):
        parser.error("--send-seq 与 --expect-op 必须同时指定")
    if args.send_seq is not None:
        if len(args.send_seq) != 1 or not 0 <= args.send_seq[0] <= 2147483647:
            parser.error("一次只能指定一个有效序号")
        args.send_seq = args.send_seq[0]
        if not sys.stdin.isatty():
            parser.error("发送操作请使用交互终端")
    try:
        session = admin_session(args.config)
        imei = _select_module(_request(*session, "/api/dashboard").get("modules"), args.imei_last4)
        print(f"正在只读核对 IMEI 末四 {imei[-4:]}，请勿同时切卡、写卡或同步。", flush=True)
        view, targets, engine, fallback = _read(session, imei, args)
        if args.send_seq is not None:
            if engine != "libeuicc":
                raise ComparisonError("定向测试发送要求服务已启用 libeuicc。")
            if args.send_seq not in targets or targets[args.send_seq]["operation"] != args.expect_op:
                raise ComparisonError("目标序号不存在或操作类型不符，未发送。")
            if args.send_seq != min(targets):
                raise ComparisonError("该 Profile 还有更早的切卡回执，请先核实较小的序号。")
        if not targets:
            print("目标 Profile 没有待发切卡回执，未探测网络，未发送。")
            return 0
        report = preflight(args.expect_host, _cafile(args.config), fallback=fallback)
        print("网络预检通过，{source} {family}，DNS {dns_ms} ms，TCP {tcp_ms} ms，"
              "TLS {tls_ms} ms，{tls} 证书及域名校验通过。".format(**report))
        if args.send_seq is None:
            print("仅做只读核对和网络预检，未发送或删除回执。")
        else:
            _deliver(session, imei, args, view, targets)
        return 0
    except NetworkError as exc:
        print(f"网络预检失败，未发送回执。{exc}", file=sys.stderr)
    except ComparisonError as exc:
        print(exc, file=sys.stderr)
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print("操作中止，请在交互终端运行。", file=sys.stderr)
    except (OSError, HTTPException, yaml.YAMLError, ValueError, TypeError, OverflowError, KeyError):
        print("无法核实配置、证书或服务响应，请检查本机服务。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
