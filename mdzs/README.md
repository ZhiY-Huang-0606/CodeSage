# 码盾智审

使用现有 Python 3.10 环境，项目位置为 `/data2/hzy/mdzs`。

网页入口：`bash start.sh --host 0.0.0.0 --port 8001`。
对外启动前需要设置网页访问令牌 `API_TOKEN`；网页令牌与 DeepSeek 密钥不同。
配置仍从原 `.env` 读取，进程环境变量优先。此迁移不重写 `.env` 或 Conda 环境。

最终实验入口：`bash mdzs_final200/manage_final.sh plan`、`night`、`status`、`report`。
网页和实验都使用 `mdzs_final200/api_core.py` 的 API 分析与结论复核方法。
模型默认 `deepseek-v4-pro`，可以通过 `MDZS_API_MODEL` 选择已支持的 Flash 配置。
疑似结果依原规则作为阳性告警，原始分析和模型响应仍保留；技术错误不能转换为漏洞。
网页不提供旧版自动补丁生成与静态验证功能，页面上也不再展示相应计数。

保留目录：最终审计核心 `mdzs_final200/`、网页服务 `mdzs_web/`、现有页面样式 `frontend/`、
原始数据 `datasets/`、处理后的数据 `experiments/`、存在时的 `data/datasets/`、
冻结上下文实际引用的源码仓库、已完成的最终 200 条实验结果。
`runtime/` 用于保存新网页任务记录。`.env` 与 `scripts/use_deepseek_env.sh` 保留。

已有 200 条结果的预测、签名和指标不改动。清理迁移后的执行代码具有新的指纹，
因此后续重新运行请新建结果目录（使用 `night`），不要续跑旧代码签名的结果目录。
`status` 和 `report` 仍可读取与导出已有结果。

根目录的 `requirements.lock.txt` 根据现有环境的真实已安装版本生成，仅列出最终运行直接及间接依赖。
没有安装、卸载或升级环境中的包。启动与实验使用源文件，不需要重新 `pip install -e .`。
旧 `codesage`、`madun` 命令不再作为入口；使用以上最终版命令。
如果以后需要登记新网页命令，可在项目目录执行 `python -m pip install -e . --no-deps --no-build-isolation`。
