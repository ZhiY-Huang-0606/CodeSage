# 码盾智审最终实验

保持原四组各 50 条的冻结选择、最终提示词、漏洞清单、上下文核查、API 独立判断和保守阳性规则。
未修改 `api_core.py`、`prompts.py`、`public_results.py`、漏洞清单或实验输入。

使用项目原 `.env` 和已有 Python 3.10 环境。
`run_api_eval.py` 的运行配置改由本目录 `runtime_config.py` 提供，已不依赖 `codesage`。

```bash
cd /data2/hzy/mdzs
bash mdzs_final200/manage_final.sh plan
bash mdzs_final200/manage_final.sh status
bash mdzs_final200/manage_final.sh report
```

若需要重新运行并产生新的计费请求：

```bash
MDZS_API_MODEL=deepseek-v4-pro bash mdzs_final200/manage_final.sh night
```

每次 `night` 都创建新的结果目录。已有最终 200 条证据继续保留，原指标不会被迁移改写。
不要在迁移后的执行代码上 `resume` 清理前的结果目录：它记录的是旧代码指纹。
导出报告时可能显示当前代码与历史执行快照不一致，这是如实的版本差异，不代表已保存结果被改写。

`manage_final.sh` 仍支持新版本运行的暂停、状态、续跑和失败重试。
最终核心保留单阶段最多 10 次 HTTP 请求、单样本最多 30 次请求和 65536 输出 Token 的预算。
网页经 `mdzs_web/server.py` 调用同一核心；粘贴的 C/C++ 源码只有与冻结索引精确匹配时才使用对应仓库上下文，
其他输入如实按仅有提交代码处理。
