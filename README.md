# certclock


[![ci](https://github.com/xuange-hu/certclock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/certclock/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/certclock/releases/tag/v1)

**证书 2028 年才过期,但 Chrome 2027-03-15 就不再信任 P-256 CA。certclock 用迁移里程碑倒推证书有效期,把「活过政策红线」的资产挑出来。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd certclock
python -m pip install "certclock @ git+https://github.com/xuange-hu/certclock@v1"
python -m certclock --certs config/certs.json
python -m certclock --certs config/certs.json --format json
python -m certclock --certs config/certs.json --fail-on critical
```

第一条命令输出：

```text
certclock report
  scanned   : 4
  findings  : 4
  [critical] CC001 certs.json:1 cert outlives Chrome P-256 milestone
             evidence: name=legacy-ca not_after=2028-06-01 ca=Root-P-256 milestone=2027-03-15
  [high    ] CC002 certs.json:2 classical cert outlives 2030 target
             evidence: name=long-rsa not_after=2031-01-01 target=2030-12-31
  [high    ] CC004 certs.json:4 unknown key algorithm
             evidence: name=mystery key_algo=SECRET
  [medium  ] CC003 certs.json:3 certificate expires within 30 days
             evidence: name=soon not_after=2026-12-20 remaining=19d
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| CC001 | critical | a P-256 CA chain has validity beyond 2027-03-15 |
| CC002 | high | classical algorithm certificate remains valid past the NSA target |
| CC003 | medium | certificate renewal is imminent |
| CC004 | high | certificate algorithm is absent or unrecognised |

## 设计要点

- The reference date comes from the input, not the host clock, so a result is reproducible years later.
- Milestones are constants with source in the rule description, not magic numbers buried in logic.
- An unknown algorithm is a high finding: an unclassifiable certificate cannot be assumed compliant.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：Google 明确 Chrome 2027-03-15 停止信任 P-256 CA；NSA 目标 2030 前全面迁移。spfchain 管邮件认证链,certclock 管证书有效期与政策时间线的冲突。

## 许可

MIT — xuange-hu
