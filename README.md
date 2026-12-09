# xorcrypt

> 弱加密(固定头部 + 重复密钥 XOR)**解密服务**。只保留解密,全部通过命令操作,无界面。
> 可作为后台服务:监视一个文件夹,自动解密落进来的文件;支持开机自启、后台静默启停。

---

## 这是什么

有一种很弱的文件"加密":开头加一段固定 **头部**(默认 512 字节),正文用一把 **256 字节密钥反复异或**;而文件里一段恒为全 0 的区域异或后会**直接暴露密钥**,所以**不需要密码**即可还原。

本工具把"解密"做成一个**后台服务**:指定一个监视目录,凡是落进去的加密文件,自动解密到输出目录(保持原文件名)。也可以用一条命令手动解密单个文件。

> ⚠️ 仅用于**还原你自己的、被这种弱方案处理过的文件**。请勿用于你无权处理的文件。

## 安装 Python(只需一次)

- **Windows**:到 https://www.python.org/downloads/ 下载安装,安装时勾上 **“Add python.exe to PATH”**。
- **macOS / Linux**:通常自带 `python3`,没有就用系统包管理器安装。

验证(Windows 用 `py`,Mac/Linux 用 `python3`):

```bash
py --version
```

> 下面命令统一写 `python`;Windows 请用 `py`,macOS/Linux 用 `python3`。

## 下载

本仓库页面 **Code → Download ZIP** 解压,或:

```bash
git clone https://github.com/nimgnus21/xorcrypt.git
```

---

## 命令一览

| 命令 | 作用 |
|------|------|
| `install`   | 保存配置(监视目录、输出目录)并设置**开机自启** |
| `uninstall` | 取消开机自启(`--purge` 连配置、日志一并删除) |
| `start`     | 启动后台服务(**静默、无窗口**) |
| `stop`      | 停止后台服务 |
| `status`    | 查看运行状态、配置与最近日志 |
| `decrypt`   | **单次**手动解密一个文件 |
| `run`       | 前台监视循环(供后台/自启调用,一般不手动用) |

## 用作后台服务(推荐)

**第 1 步:安装**——指定"监视目录"和"输出目录"。加密文件放进监视目录,解密结果会出现在输出目录。

```bash
python xorcrypt.py install --watch "D:\Encrypted" --out "D:\Decrypted"
```

这会保存配置,并设置开机自启:
- **Windows**:写入注册表 `HKCU\...\Run` 键,下次登录自动后台启动。
- **Linux**:创建并启用 systemd 用户服务 `xordecrypt.service`。

> 只想存配置、暂不开机自启:加 `--no-autostart`。

**第 2 步:启动服务**(静默后台运行):

```bash
python xorcrypt.py start
```

**查看状态 / 停止**:

```bash
python xorcrypt.py status
```

```bash
python xorcrypt.py stop
```

之后你只要把加密文件丢进监视目录,几秒内就会在输出目录看到解密好的文件(文件名保持不变)。所有动作都记录在日志里,`status` 会显示最近几条。

## 单次手动解密

不想开服务,只解一个文件:

```bash
python xorcrypt.py decrypt -i "secret.pdf"
```

默认输出到该文件同目录的 `解密结果\` 文件夹、保持原文件名;也可用 `-o` 指定输出路径。
如果文件本来就没加密,会直接提示"无需解密"。

## 卸载

```bash
python xorcrypt.py uninstall
```

取消开机自启并停止服务(保留配置与日志)。要连配置、日志一起删掉:

```bash
python xorcrypt.py uninstall --purge
```

## 参数

- `--watch <目录>` / `--out <目录>`:监视目录、输出目录(`install` 用)。
- `--keylen N`:密钥长度,默认 256。
- `--header N`:头部长度,默认 512。
- `--expect <hex>`:`decrypt` 时自定义"对答案"的开头字节(非常见格式时用)。
- `--no-autostart`:`install` 时不设开机自启。
- `--purge`:`uninstall` 时连配置、日志一并删除。

## 配置与日志位置

- Windows:`%APPDATA%\xordecrypt\`
- Linux/macOS:`~/.config/xordecrypt/`

其中有 `config.json`(配置)、`service.log`(日志)、`service.pid`(进程号)、`state.json`(已处理记录)。

## 原理与局限

- 原理:异或 `0 ⊕ k = k`,明文全 0 处密文即密钥;文件里有一段 **≥ 密钥长度** 的连续全 0,就能整把捞出密钥再异或还原。解密后用文件魔数(`%PDF`、OLE、ZIP)校验是否还原正确。
- 局限:需要文件里存在足够长的连续全 0 区(老式 OLE 文档常有;现代压缩格式不一定)。没有就解不出来,`decrypt` 会如实报错。本工具不处理真正的加密(如 AES)。

## 许可证

[MIT](LICENSE) —— 仅供学习与研究使用。
