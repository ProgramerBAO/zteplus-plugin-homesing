# 发布清单

仓库名 zteplus-plugin-homesing。单个公开仓库只发布一个插件，填写 Description，添加 zteplus-plugin 与 zteplus-cat-network 两个 Topic。当前只有 ARM64 完整版，不标 Lite 或必须 USB。

- 先完成兼容性测试，检查源码、提交历史和解压后的程序没有个人配置、私钥、订阅、设备信息、构建机路径。使用独立发布密钥并离线备份，不在仓库内生成或保存私钥。
- 提交经审查的源码、构建脚本和测试，版本号与 manifest 一致，每次发布增加 revision。检查所用依赖的再分发许可及声明，随二进制提供对应源码，包括固定提交的依赖与所需构建材料。
- 检查公开范围后发布正式 Release，不勾选 Draft 或 Pre-release。上传 homesing-arm64.rpkg、唯一的 homesing.pub 和 SHA256SUMS.txt。校验从 Release 下载的文件并试装。不要附带 source.json、私有脚本、私有配置或旧版安装包。
- 市场按 Topic 搜索并读取最新正式 Release，索引可能有延迟。发布后验证市场识别、签名、安装和版本升级。
- 核对上游最新指南 https://github.com/MiohalationM/zteplus/blob/main/skills/zteplus-plugin-adapt/SKILL.md 。若上游默认分支改变，从仓库 README 的插件适配指南进入。

