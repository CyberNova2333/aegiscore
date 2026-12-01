<!-- aegiscore · 请保留适用项并填写真实证据；不适用标记 N/A 并说明理由。 / Keep applicable items; explain N/A and unrun checks. -->

## 变更说明 / Summary

<!-- 为什么改、改了什么、关联 Issue；不要在公开 PR 中披露敏感漏洞或凭据。 -->

## 影响范围 / Impact

<!-- 受影响模块、兼容性、配置/数据/接口迁移、回滚方式；无影响请说明。 -->

## 验证 / Verification

| 检查或命令 / Check or command | 结果 / Result | 证据、环境或未运行原因 / Evidence or limitation |
| --- | --- | --- |
| | | |

## 项目专项检查 / Project-specific checks

- [ ] 审查内核与插件：验证冻结机制、分层、fail-closed、规则围栏与 LLM 审查异常，检查拒绝或不确定决策不能被放行。
- [ ] 代理与 SSE：测试跨分片扣留、取消/超时、错误语义、违规尾部不泄漏及上游资源清理。
- [ ] 控制台、密钥和告警：检查回环、Host/Origin/CSRF、权限、SSRF/DNS、敏感信息脱敏和并发撤权。
- [ ] 按实际 package scripts 记录分层、单元、集成与模拟上游验证；不使用真实密钥或生产数据，真实部署需独立授权。

## 通用检查 / Common checklist

- [ ] 变更与文档、配置、测试及实际行为一致；已列明兼容性、风险和未验证项。
- [ ] 遵循本仓库现行提交、署名、签名与分支要求；未绕过测试或安全门禁。
- [ ] 未引入凭据、个人敏感数据、未经授权的第三方素材；新增第三方内容已记录来源及有效许可。

## 贡献与授权 / Contribution and licensing

- [ ] 我拥有提交内容所需的授权权限，并按适用的原有许可证及贡献指南提供贡献。 / I have the necessary rights and submit under the applicable existing licenses and contribution policy.
