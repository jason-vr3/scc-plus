"""Compare two fresh, read-only eUICC snapshots through the running local service."""

import argparse
import getpass
import json
import re
import sys
import warnings
from http.client import HTTPException
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, ProxyHandler, Request, build_opener

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config import VERSION


class ComparisonError(Exception):
    """Messages may be printed. Never include untrusted response text or identifiers."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def local_service(path):
    with path.open(encoding="utf-8") as stream:
        cfg = yaml.safe_load(stream)
    web = cfg.get("web", {}) if isinstance(cfg, dict) else None
    if not isinstance(web, dict):
        raise ComparisonError("配置文件 web 部分无效。")
    host = web.get("host", "0.0.0.0")
    if host in ("127.0.0.1", "0.0.0.0", "localhost"):
        host = "127.0.0.1"
    elif host in ("::1", "::"):
        host = "[::1]"
    else:
        raise ComparisonError("仅支持本机回环连接，当前监听地址不适用。")
    port = int(web.get("port", 7578))
    username = web.get("username", "admin")
    if not 1 <= port <= 65535 or not isinstance(username, str) or not username.strip():
        raise ComparisonError("请检查 Web 端口和管理员账户设置。")
    return f"http://{host}:{port}", username


def _request(opener, origin, path, payload=None):
    headers = {"Accept": "application/json"}
    body = None
    if payload is not None:
        headers.update({"Content-Type": "application/json", "Origin": origin})
        body = json.dumps(payload).encode()
    try:
        card_operation = path in ("/api/esim/compare", "/api/esim/notifications/sync")
        with opener.open(Request(origin + path, data=body, headers=headers),
                         timeout=300 if card_operation else 15) as response:
            result = json.load(response)
    except HTTPError as exc:
        exc.close()
        hint = {401: "请核对管理员密码或会话", 403: "需要管理员权限",
                404: "请检查服务版本", 409: "请检查模块状态及是否有其他任务",
                429: "登录已限流，请稍后重试"}.get(exc.code, "请检查本机服务及两个引擎的状态")
        raise ComparisonError(f"{path} 返回 HTTP {exc.code}，{hint}。") from None
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise ComparisonError(f"{path} 未成功，请检查服务日志。")
    return result


def admin_session(path):
    origin, username = local_service(path)
    opener = build_opener(ProxyHandler({}), _NoRedirect(), HTTPCookieProcessor(CookieJar()))
    if _request(opener, origin, "/healthz").get("version") != VERSION:
        raise ComparisonError("运行中的服务与脚本版本不同，请先完成升级。")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass("请输入 SCC-plus Web 管理员密码（不回显） ")
    login = _request(opener, origin, "/api/login", dict(username=username, password=password, remember=False))
    del password
    if login.get("role") != "admin":
        raise ComparisonError("需要管理员账户。")
    return opener, origin


def _select_module(modules, tail):
    if not isinstance(modules, list) or any(not isinstance(m, dict) or not isinstance(m.get("imei"), str)
                                            for m in modules):
        raise ComparisonError("模块列表无效。")
    matches = [m for m in modules if m["imei"].endswith(tail)]
    if len(matches) != 1 or not re.fullmatch("[0-9]{15}", matches[0]["imei"]):
        raise ComparisonError("IMEI 末四未匹配到唯一有效模块。")
    mod = matches[0]
    if mod.get("online") is not True or mod.get("busy_op") or mod.get("flight_mode"):
        raise ComparisonError("目标模块离线、忙或处于飞行模式。")
    return mod["imei"]


def _snapshot(engine, row):
    def require(condition, field):
        if not condition:
            raise ComparisonError(f"{engine} 的{field}缺失、无效或重复，无法确认一致。")

    require(isinstance(row, dict) and not row.get("cached")
            and all(row.get(flag, True) is True for flag in ("ok", "has_esim", "available")), "实时读卡结果")
    eid, aid, space = (row.get(k) for k in ("eid", "aid", "free_nvram_bytes"))
    require(isinstance(eid, str) and re.fullmatch("[0-9]{32}", eid), " EID ")
    require(isinstance(aid, str) and re.fullmatch("(?:[0-9A-Fa-f]{2}){5,16}", aid), " AID ")
    require(type(space) is int and space >= 0, "剩余空间")
    require(isinstance(row.get("profiles"), list), " Profile 列表")
    profiles = {}
    for item in row["profiles"]:
        require(isinstance(item, dict), " Profile 条目")
        iccid = item.get("iccid")
        state = item.get("profileState", item.get("state"))
        require(isinstance(iccid, str) and re.fullmatch("[0-9]{18,22}", iccid)
                and iccid not in profiles, " ICCID ")
        require(isinstance(state, str) and state.lower() in ("enabled", "disabled"), " Profile 状态")
        profiles[iccid] = state.lower()
    entries = row.get("notification_items")
    count = row.get("pending_notifications")
    require(row.get("notification_list_ok") is True and isinstance(entries, list)
            and type(count) is int and count == len(entries), "回执列表")
    receipts = {}
    for entry in entries:
        require(isinstance(entry, dict), "回执条目")
        seq, op, tail = (entry.get(k) for k in ("seq", "operation", "iccid_tail"))
        require(type(seq) is int and 0 <= seq <= 2147483647 and seq not in receipts
                and op in ("install", "enable", "disable", "delete") and isinstance(tail, str), "回执字段")
        receipts[seq] = (op, tail)
    return {"EID": eid, "AID": aid.upper(), "剩余空间": space, "Profile 列表或状态": profiles, "回执": receipts}


def compare(data, expected_eid=None, expected_count=None, *, quiet=False):
    if not isinstance(data, dict):
        raise ComparisonError("未取得双引擎结果。")
    views = []
    for engine in ("lpac", "libeuicc"):
        view = _snapshot(engine, data.get(engine))
        views.append(view)
        if not quiet:
            profiles = view["Profile 列表或状态"]
            print(f"{engine}  EID 末四 {view['EID'][-4:]}  剩余 {view['剩余空间']} B  "
                  f"Profile {len(profiles)} 个  待处理回执 {len(view['回执'])} 条")
            for iccid, state in sorted(profiles.items()):
                print(f"  ICCID 末四 {iccid[-4:]}  {state}")
    left, right = views
    differences = [field for field in left if left[field] != right[field]]
    if type(data.get("notifications_match")) is not bool:
        raise ComparisonError("缺少服务端完整回执核对结果。")
    if not data["notifications_match"] and "回执" not in differences:
        differences.append("回执")
    if differences:
        raise ComparisonError("两引擎读取结果不一致，涉及" + "、".join(differences) + "。")
    if expected_eid is not None and not left["EID"].endswith(expected_eid):
        raise ComparisonError("EID 末四与预期不符。")
    if expected_count is not None and len(left["Profile 列表或状态"]) != expected_count:
        raise ComparisonError("Profile 数量与预期不符。")
    if not quiet:
        print("只读对比通过。EID、AID、完整 ICCID 与状态、剩余空间及回执一致。未测试写入。")
    return left


def _last4(value):
    if not re.fullmatch("[0-9]{4}", value):
        raise argparse.ArgumentTypeError("请输入 4 位数字")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description="通过本机运行中的 SCC-plus 只读对比 lpac 和 libeuicc")
    parser.add_argument("--config", type=Path, default=ROOT / "config.yaml")
    parser.add_argument("--imei-last4", required=True, type=_last4, help="目标模块 IMEI 末四")
    parser.add_argument("--eid-last4", type=_last4, help="预期卡片 EID 末四")
    parser.add_argument("--expect-count", type=int, help="预期 Profile 总数")
    args = parser.parse_args(argv)
    if args.expect_count is not None and args.expect_count < 0:
        parser.error("Profile 数量不能为负数")
    try:
        opener, origin = admin_session(args.config)
        imei = _select_module(_request(opener, origin, "/api/dashboard").get("modules"), args.imei_last4)
        print(f"正在只读对比 IMEI 末四 {imei[-4:]}，请勿同时切卡或写卡。", flush=True)
        result = _request(opener, origin, "/api/esim/compare", {"module": imei})
        compare(result.get("data"), args.eid_last4, args.expect_count)
        return 0
    except ComparisonError as exc:
        print(exc, file=sys.stderr)
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print("已中止。请在可隐藏密码输入的交互终端运行。", file=sys.stderr)
    except (OSError, HTTPException, yaml.YAMLError, ValueError, TypeError, OverflowError):
        print("无法读取配置或访问本机服务，请检查配置、服务状态和响应。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
