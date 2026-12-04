# 客户只读看板

GeoLook 可在同一个网址区分管理员和客户：管理员继续使用 `GEOLOOK_TOKEN`；客户使用自己的邮箱通过 Cloudflare Access 验证后，只能查看获分配项目的汇总和任务状态。客户页面不会调用管理员 API，也不显示项目配置、密钥或任务内部备注。

## 启用前准备

1. 在运行 GeoLook 的 Python 环境安装可选依赖：`pip install 'PyJWT[crypto]'`。
2. 在 `.env` 设置 `GEOLOOK_CF_ACCESS_TEAM=https://<团队名>.cloudflareaccess.com` 和 `GEOLOOK_CF_ACCESS_AUD=<应用程序 AUD>`。AUD 在 Cloudflare Zero Trust → Access 控制 → 应用程序 → GeoLook 应用的其他设置中。GeoLook 会验证 Access JWT 的签名、签发者、受众和有效期；不会信任未验证的邮箱请求头。
3. 在 `work/client_access.json` 建立客户邮箱到项目标识的映射，例如：

   ```json
   {"clients":{"client@example.com":["iwithfuture"]}}
   ```

4. 在 Cloudflare Access 添加 One-time PIN 登录方式，并在 GeoLook 应用中允许使用。为每位客户邮箱建立 Allow 策略；管理员策略继续只允许管理员邮箱。不要把 `GEOLOOK_TOKEN` 发给客户。
5. 重启 GeoLook 服务。客户打开看板网址，输入自己的邮箱并使用邮件验证码，随后看到只读页面。客户名单为空或配置缺失时，不会授予客户权限。

每个项目的完整数据仍保存在本机 `work/`，客户页面只返回 `client_access.json` 指定的项目。添加或移除邮箱时，同时更新 Cloudflare Access 策略和本机映射。移除客户后应撤销其 Access 会话。
