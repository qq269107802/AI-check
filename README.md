#  · 平台云端签到

一个 Cloudflare Worker 单文件控制台，每天自动签到领积分：**Trae / WorkBuddy / Mobile claw / MiniMax Code /豆包/ 华为码道（CodeArts）**。

## 部署到 Cloudflare Workers

1. 进入 Cloudflare Dashboard → Workers & Pages → Create Worker，命名为 `signin-all`。
2. 点 **Edit code**，把本仓库 `worker.js` 全文粘贴进去 → **Deploy**。
3. 在 Worker 的 Settings → Variables 里添加绑定：
   - KV Namespace：变量名 `KV`（先到 Storage & Databases → KV 创建命名空间）
   - Secret `ADMIN_TOKEN`：控制台登录密码
   - Secret `MASTER_KEY`：32 字节随机值的 base64（浏览器控制台运行 `btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))` 生成，44 字符、以 `=` 结尾），**丢失后所有已存令牌无法解密**
   - Secret `CRON_SECRET`（可选）：`/cron` 独立口令，缺省回落到 `ADMIN_TOKEN`
4. Settings → Triggers → Cron Triggers 加：`10 0 * * *`（北京时间 08:10；UTC 时间）。需要补签可再加 `20 2 * * *`（北京 10:20）。
5. 打开 `https://signin-all.<你的子域>.workers.dev`，输入 `ADMIN_TOKEN` 进入控制台添加账号。

也可以用 `deploy.py` 通过 Cloudflare API 更新已有 Worker（需要 Workers Script:Edit 权限的 API Token）：

```bash
CLOUDFLARE_API_TOKEN=xxx python deploy.py <AccountID>
```

上传前会自动备份线上代码，KV / Secret 绑定原样继承。

## 添加账号

| 平台 | 方式 |
| --- | --- |
| Trae | 抖音扫码，把跳回 `127.0.0.1:17388/...` 的整段链接粘回控制台 |
| WorkBuddy | 微信扫码，授权后自动保存 |
| mobile claw | 国内版设备授权，手机登陆 | （好像无法签到，懒得换了）
| MiniMax Code | 控制台点「添加账号」→ 打开官方授权页 → 输入页面上显示的用户码并确认 → 控制台自动保存 |
| 华为码道 | 控制台点「添加账号」→ 华为云登录授权 → 把跳回 `127.0.0.1:8791/authentication?secret=…` 的整段链接粘贴进来（粘贴即绑定） |
|豆包|  cookies登陆
MiniMax 的 refresh token 会由 Worker 自动轮换；华为码道的临时 AK/SK 有有效期，过期后重新授权一次即可。

## 数据与安全

- 所有令牌 / AK-SK 用 `MASTER_KEY` 派生的 AES-256-GCM 加密后存在同一个 KV 里，按 `trae:` / `wb:` / `qoder:` / `mm:` / `hw:` 前缀隔离，接口永不下发明文。
- 页面还提供通知（Telegram / QQ 机器人）、多账号管理、手动签到、全部签到与状态巡检。
- 本项目的平台接口均为非官方逆向接口，仅供个人学习与实验参考；使用风险自负，请勿批量刷量。

## 来源

- 基础三平台单文件 Worker：[ggzhzc/workbuddy-trae-checkin](https://github.com/ggzhzc/workbuddy-trae-checkin)
- MiniMax Code 接口参考：[DewellNaa/ai-token-checkin-workers](https://github.com/DewellNaa/ai-token-checkin-workers)、[AIcivilization/dsh-checkin-all](https://github.com/AIcivilization/dsh-checkin-all)
- 华为码道接口参考：[AIcivilization/dsh-checkin-all](https://github.com/AIcivilization/dsh-checkin-all)
- 以上都是参考其他GitHub资源，本人不会计算机编程全是AI提交，如果因为侵犯别人知识产权，请联系我。
