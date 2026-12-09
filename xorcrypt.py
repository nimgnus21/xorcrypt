#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xorcrypt —— 弱加密(固定头部 + 重复密钥 XOR)解密服务。

只保留「解密」功能, 全部通过命令操作, 无交互界面。
可作为后台服务:监视一个文件夹, 自动解密落进来的文件。

命令一览:
  install    安装:保存配置 + 设置开机自启(Windows 注册表 Run 键 / Linux systemd 用户服务)
  uninstall  卸载:取消开机自启
  start      启动后台服务(静默, 无窗口)
  stop       停止后台服务
  status     查看服务状态与配置
  run        前台运行监视循环(start 与开机自启在后台调用它, 一般不手动用)
  decrypt    单次手动解密一个文件

典型用法:
  python xorcrypt.py install --watch "D:\\Encrypted" --out "D:\\Decrypted"
  python xorcrypt.py start
  python xorcrypt.py status
  python xorcrypt.py stop
  python xorcrypt.py decrypt -i secret.pdf
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import time

DEF_KEYLEN = 256
DEF_HEADER = 512
POLL_SECONDS = 3          # 监视轮询间隔
IS_WIN = (os.name == "nt")
RUN_KEY_NAME = "XorDecryptService"

# 不同文件类型开头的固定"魔数", 解密后对上即说明还原正确。
KNOWN_MAGICS = [
    ("PDF",               b"%PDF"),
    ("老式 Office (OLE)", bytes.fromhex("d0cf11e0a1b11ae1")),
    ("ZIP / 新版 Office", bytes.fromhex("504b0304")),
]


# ======================= 解密核心 =======================
def repeating_xor(data: bytes, key: bytes) -> bytes:
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def match_magic(plaintext: bytes, expect: bytes = None):
    if expect is not None:
        return ("自定义前缀", expect) if plaintext[:len(expect)] == expect else None
    for name, mg in KNOWN_MAGICS:
        if plaintext[:len(mg)] == mg:
            return (name, mg)
    return None


def _try_one_header(cipher_with_header: bytes, header: int, keylen: int):
    """跳过 header 字节后, 靠最长的全 0 区还原密钥并解密。返回 (key, plaintext, start, length) 或 None。"""
    if header >= len(cipher_with_header):
        return None
    cipher = cipher_with_header[header:]
    n = len(cipher)
    if n < keylen:
        return None
    # 找最长的 "cipher[i] == cipher[i+keylen]" 连续段(对应明文里一段恒定/全 0 区)
    best_start = best_len = cur_start = cur_len = 0
    for i in range(n - keylen):
        if cipher[i] == cipher[i + keylen]:
            if cur_len == 0:
                cur_start = i
            cur_len += 1
            if cur_len > best_len:
                best_len, best_start = cur_len, cur_start
        else:
            cur_len = 0
    region_len = best_len + keylen
    if region_len < keylen:
        return None
    key = bytearray(keylen)
    filled = [False] * keylen
    for off in range(best_start, best_start + region_len):
        r = off % keylen
        if not filled[r]:
            key[r] = cipher[off]
            filled[r] = True
    if not all(filled):
        return None
    return bytes(key), repeating_xor(cipher, bytes(key)), best_start, region_len


def recover_core(blob, keylen, header, autohdr, expect):
    """成功返回 dict(header,key,plaintext,hit); 失败返回 (None, 原因)。"""
    candidates = [header, 0, 512, 256, 128, 1024, 2048, 768, 1536] if autohdr else [header]
    seen = set()
    for h in candidates:
        if h in seen:
            continue
        seen.add(h)
        res = _try_one_header(blob, h, keylen)
        if not res:
            continue
        key, plaintext, _, _ = res
        hit = match_magic(plaintext, expect)
        if hit or not autohdr:
            return dict(header=h, key=key, plaintext=plaintext, hit=hit), None
    return None, "没能让正文以已知魔数开头(可能不是这种加密, 或没有足够长的全 0 区)"


# ======================= 配置 / 路径 =======================
def app_dir():
    if IS_WIN:
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    d = os.path.join(base, "xordecrypt")
    os.makedirs(d, exist_ok=True)
    return d


CONFIG_FILE = os.path.join(app_dir(), "config.json")
PID_FILE = os.path.join(app_dir(), "service.pid")
LOG_FILE = os.path.join(app_dir(), "service.log")
STATE_FILE = os.path.join(app_dir(), "state.json")


def load_config():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_config(cfg):
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S") + "  " + msg
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass
    return line


# ======================= 进程存活判断 =======================
def _pid_alive(pid):
    if pid <= 0:
        return False
    if IS_WIN:
        import ctypes
        PROCESS_QUERY = 0x1000
        h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY, False, pid)
        if h:
            ctypes.windll.kernel32.CloseHandle(h)
            return True
        return False
    else:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True


def read_pid():
    try:
        with open(PID_FILE) as f:
            return int(f.read().strip())
    except Exception:
        return 0


# ======================= 监视循环(服务主体) =======================
def _decrypt_one(path, out_dir, keylen, header):
    """尝试解密一个文件。返回 (状态, 说明)。状态: ok / skip_plain / fail / error"""
    try:
        blob = open(path, "rb").read()
    except Exception as e:
        return "error", f"读取失败: {e}"
    if match_magic(blob):
        return "skip_plain", "开头已是正常格式, 没有被这种方式加密, 跳过"
    r, err = recover_core(blob, keylen, header, True, None)
    if r is None:
        return "fail", err
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, os.path.basename(path))   # 保持原文件名
    with open(out, "wb") as f:
        f.write(r["plaintext"])
    t = r["hit"][0] if r["hit"] else "未知类型"
    return "ok", f"识别为 {t}, 头部 {r['header']} 字节 -> {out}"


def do_run(args):
    """前台监视循环。写 PID, 轮询 watch 目录, 自动解密到 out 目录。收到终止信号干净退出。"""
    cfg = load_config()
    watch = cfg.get("watch")
    out = cfg.get("out")
    keylen = int(cfg.get("keylen", DEF_KEYLEN))
    header = int(cfg.get("header", DEF_HEADER))
    if not watch or not out:
        log("启动失败: 还没配置 watch/out 目录, 请先运行 install。")
        sys.exit("还没配置监视目录, 请先运行: python xorcrypt.py install --watch <目录> --out <目录>")

    with open(PID_FILE, "w") as f:
        f.write(str(os.getpid()))

    stop = {"flag": False}

    def _handle(signum, frame):
        stop["flag"] = True
    try:
        signal.signal(signal.SIGTERM, _handle)
        signal.signal(signal.SIGINT, _handle)
    except Exception:
        pass

    log(f"服务启动 (pid={os.getpid()}) 监视: {watch}  输出: {out}")
    try:
        state = json.load(open(STATE_FILE)) if os.path.exists(STATE_FILE) else {}
    except Exception:
        state = {}

    try:
        while not stop["flag"]:
            try:
                names = os.listdir(watch) if os.path.isdir(watch) else []
            except Exception as e:
                log(f"读取监视目录失败: {e}")
                names = []
            for name in names:
                p = os.path.join(watch, name)
                if not os.path.isfile(p):
                    continue
                try:
                    st = os.stat(p)
                    sig = f"{st.st_size}:{int(st.st_mtime)}"
                except Exception:
                    continue
                if state.get(p) == sig:      # 这个版本已处理过, 跳过
                    continue
                status, detail = _decrypt_one(p, out, keylen, header)
                state[p] = sig
                try:
                    json.dump(state, open(STATE_FILE, "w"))
                except Exception:
                    pass
                if status == "ok":
                    log(f"[解密成功] {name}: {detail}")
                elif status == "skip_plain":
                    log(f"[跳过] {name}: {detail}")
                elif status == "fail":
                    log(f"[未能解密] {name}: {detail}")
                else:
                    log(f"[错误] {name}: {detail}")
            for _ in range(POLL_SECONDS * 2):   # 睡眠期间也能较快响应停止
                if stop["flag"]:
                    break
                time.sleep(0.5)
    finally:
        log("服务停止")
        try:
            os.remove(PID_FILE)
        except Exception:
            pass


# ======================= 启停 / 状态 =======================
def _spawn_worker():
    """静默、脱离终端地启动一个后台 worker(调用自身的 run)。"""
    script = os.path.abspath(__file__)
    if IS_WIN:
        exe = sys.executable
        pyw = exe[:-10] + "pythonw.exe" if exe.lower().endswith("python.exe") else exe
        if os.path.exists(pyw):
            exe = pyw
        DETACHED_PROCESS = 0x00000008
        CREATE_NO_WINDOW = 0x08000000
        subprocess.Popen(
            [exe, script, "run"],
            creationflags=DETACHED_PROCESS | CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True)
    else:
        subprocess.Popen(
            [sys.executable, script, "run"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)


def do_start(args):
    pid = read_pid()
    if pid and _pid_alive(pid):
        print(f"服务已在运行 (pid={pid})。")
        return
    cfg = load_config()
    if not cfg.get("watch") or not cfg.get("out"):
        sys.exit("还没配置监视目录, 请先运行: python xorcrypt.py install --watch <目录> --out <目录>")
    _spawn_worker()
    # 等 worker 写出 PID
    for _ in range(10):
        time.sleep(0.3)
        pid = read_pid()
        if pid and _pid_alive(pid):
            print(f"服务已启动 (pid={pid}), 后台静默运行。日志: {LOG_FILE}")
            return
    print("已尝试启动, 但没确认到进程。查看日志: " + LOG_FILE)


def do_stop(args):
    pid = read_pid()
    if not pid or not _pid_alive(pid):
        print("服务没有在运行。")
        try:
            os.remove(PID_FILE)
        except Exception:
            pass
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except Exception as e:
        print(f"停止失败: {e}")
        return
    for _ in range(10):
        time.sleep(0.3)
        if not _pid_alive(pid):
            print(f"服务已停止 (pid={pid})。")
            return
    print(f"已发送停止信号, 但进程 {pid} 仍在, 可能需要手动结束。")


def do_status(args):
    pid = read_pid()
    running = bool(pid and _pid_alive(pid))
    cfg = load_config()
    print("服务状态: " + ("运行中 (pid=%d)" % pid if running else "未运行"))
    print("开机自启: " + ("已开启" if _autostart_enabled() else "未开启"))
    print("监视目录: " + (cfg.get("watch") or "(未配置)"))
    print("输出目录: " + (cfg.get("out") or "(未配置)"))
    print("密钥长度: %s   头部长度: %s" % (cfg.get("keylen", DEF_KEYLEN), cfg.get("header", DEF_HEADER)))
    print("日志文件: " + LOG_FILE)
    if os.path.exists(LOG_FILE):
        print("\n最近日志:")
        try:
            lines = open(LOG_FILE, encoding="utf-8").read().splitlines()
            for ln in lines[-8:]:
                print("  " + ln)
        except Exception:
            pass


# ======================= 开机自启 (install / uninstall) =======================
def _autostart_cmd():
    script = os.path.abspath(__file__)
    if IS_WIN:
        exe = sys.executable
        pyw = exe[:-10] + "pythonw.exe" if exe.lower().endswith("python.exe") else exe
        if os.path.exists(pyw):
            exe = pyw
        return f'"{exe}" "{script}" start'
    return f'"{sys.executable}" "{script}" start'


def _autostart_enabled():
    if IS_WIN:
        try:
            out = subprocess.run(
                ["reg", "query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                 "/v", RUN_KEY_NAME],
                capture_output=True, text=True)
            return out.returncode == 0
        except Exception:
            return False
    else:
        unit = os.path.join(os.path.expanduser("~"), ".config", "systemd", "user", "xordecrypt.service")
        return os.path.exists(unit)


def _enable_autostart():
    if IS_WIN:
        subprocess.run(
            ["reg", "add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
             "/v", RUN_KEY_NAME, "/t", "REG_SZ", "/d", _autostart_cmd(), "/f"],
            check=True, capture_output=True, text=True)
        return "已写入注册表 Run 键, 下次登录自动启动。"
    else:
        udir = os.path.join(os.path.expanduser("~"), ".config", "systemd", "user")
        os.makedirs(udir, exist_ok=True)
        unit = os.path.join(udir, "xordecrypt.service")
        with open(unit, "w") as f:
            f.write(
                "[Unit]\nDescription=XOR decrypt watch service\n\n"
                "[Service]\nType=simple\n"
                f"ExecStart={sys.executable} {os.path.abspath(__file__)} run\n"
                "Restart=on-failure\n\n"
                "[Install]\nWantedBy=default.target\n")
        try:
            subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True)
            subprocess.run(["systemctl", "--user", "enable", "xordecrypt.service"], capture_output=True)
            return f"已创建并启用 systemd 用户服务: {unit}"
        except Exception:
            return f"已创建 systemd 用户单元: {unit}(系统无 systemctl, 需手动启用)"


def _disable_autostart():
    if IS_WIN:
        subprocess.run(
            ["reg", "delete", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
             "/v", RUN_KEY_NAME, "/f"], capture_output=True, text=True)
        return "已移除注册表 Run 键。"
    else:
        unit = os.path.join(os.path.expanduser("~"), ".config", "systemd", "user", "xordecrypt.service")
        try:
            subprocess.run(["systemctl", "--user", "disable", "xordecrypt.service"], capture_output=True)
        except Exception:
            pass
        try:
            os.remove(unit)
        except Exception:
            pass
        return "已移除 systemd 用户服务。"


def do_install(args):
    cfg = load_config()
    if args.watch:
        cfg["watch"] = os.path.abspath(args.watch)
    if args.out:
        cfg["out"] = os.path.abspath(args.out)
    cfg["keylen"] = args.keylen
    cfg["header"] = args.header
    if not cfg.get("watch") or not cfg.get("out"):
        sys.exit("安装需要指定监视目录和输出目录: --watch <目录> --out <目录>")
    os.makedirs(cfg["watch"], exist_ok=True)
    os.makedirs(cfg["out"], exist_ok=True)
    save_config(cfg)
    print("已保存配置:")
    print("  监视目录: " + cfg["watch"])
    print("  输出目录: " + cfg["out"])
    if args.no_autostart:
        print("开机自启: 按要求跳过 (--no-autostart)。")
    else:
        try:
            print("开机自启: " + _enable_autostart())
        except Exception as e:
            print(f"开机自启设置失败: {e}")
    print("\n现在可以运行:  python xorcrypt.py start   启动后台服务")


def do_uninstall(args):
    # 先停服务
    pid = read_pid()
    if pid and _pid_alive(pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except Exception:
            pass
    try:
        print("取消开机自启: " + _disable_autostart())
    except Exception as e:
        print(f"取消开机自启失败: {e}")
    if args.purge:
        for p in (CONFIG_FILE, PID_FILE, STATE_FILE, LOG_FILE):
            try:
                os.remove(p)
            except Exception:
                pass
        print("已删除配置、日志等数据文件。")
    else:
        print("已保留配置与日志(加 --purge 可一并删除)。")


# ======================= 单次手动解密 =======================
def do_decrypt(args):
    blob = open(args.input, "rb").read()
    expect = bytes.fromhex(args.expect) if args.expect else None
    if match_magic(blob, expect):
        print("这个文件开头已是正常格式, 没有被这种方式加密, 无需解密。")
        return
    r, err = recover_core(blob, args.keylen, args.header, True, expect)
    if r is None:
        sys.exit(f"解密失败: {err}")
    if args.output:
        out = args.output
    else:
        outdir = os.path.join(os.path.dirname(os.path.abspath(args.input)), "解密结果")
        os.makedirs(outdir, exist_ok=True)
        out = os.path.join(outdir, os.path.basename(args.input))   # 保持原文件名
    with open(out, "wb") as f:
        f.write(r["plaintext"])
    t = r["hit"][0] if r["hit"] else "未知类型"
    print(f"解密成功! 识别为 {t}, 头部 {r['header']} 字节。")
    print("已保存(保持原文件名)到: " + out)


# ======================= 命令行 =======================
def main():
    ap = argparse.ArgumentParser(
        description="弱加密(固定头部 + 重复密钥 XOR)解密服务。只保留解密, 全部命令操作。")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("install", help="保存配置并设置开机自启")
    pi.add_argument("--watch", help="监视目录(有加密文件落入就自动解密)")
    pi.add_argument("--out", help="解密结果输出目录")
    pi.add_argument("--keylen", type=int, default=DEF_KEYLEN)
    pi.add_argument("--header", type=int, default=DEF_HEADER)
    pi.add_argument("--no-autostart", action="store_true", help="只存配置, 不设开机自启")
    pi.set_defaults(func=do_install)

    pu = sub.add_parser("uninstall", help="取消开机自启(--purge 连配置日志一并删除)")
    pu.add_argument("--purge", action="store_true")
    pu.set_defaults(func=do_uninstall)

    sub.add_parser("start", help="启动后台服务(静默)").set_defaults(func=do_start)
    sub.add_parser("stop", help="停止后台服务").set_defaults(func=do_stop)
    sub.add_parser("status", help="查看状态与配置").set_defaults(func=do_status)
    sub.add_parser("run", help="前台监视循环(供后台调用)").set_defaults(func=do_run)

    pd = sub.add_parser("decrypt", help="单次手动解密一个文件")
    pd.add_argument("-i", "--input", required=True)
    pd.add_argument("-o", "--output", help="输出路径(默认:同目录 解密结果/ 下保持原名)")
    pd.add_argument("--keylen", type=int, default=DEF_KEYLEN)
    pd.add_argument("--header", type=int, default=DEF_HEADER)
    pd.add_argument("--expect", help="自定义期望开头(hex), 如 PDF 用 25504446")
    pd.set_defaults(func=do_decrypt)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
