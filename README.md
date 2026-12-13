# dsh-doorman

> **Approval card preview 0.5.0-rc.1** / **审批卡候选版 0.5.0-rc.1**

An unofficial plugin for [DeepSeek Harness (dsh)](https://github.com/deepseek-ai/deepseek-harness)
that reviews sandbox escalation requests and shows the target and effect before you approve.
It is not affiliated with DeepSeek.

门卫是社区独立开发的 dsh 非官方插件。它在沙箱保持开启的情况下审查提权申请，审批卡会显示操作目标和影响。

The default `observe` mode keeps dsh's usual prompts. With `mode: auto`, an exact version confirmation
and the `doorman` session preset, the default `evidence` flow requires one-time approval from the user.
The reviewer can reject an action or ask the agent to retry. A model allow still requires your approval.
The allowlist remains in observation mode and grants no permissions.

## dsh 0.3.0-rc.1

This preview supports [dsh 0.3.0-rc.1](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.3.0-rc.1).
It reviews direct local `pwsh`, `bash`, `write` and `edit` escalations. Remote calls, nested calls and
`apply_patch` go straight to dsh's native approval channel. The existing 0.2.x compatibility range is unchanged.

默认 `observe` 模式保留 dsh 原有审批提示。要使用审批卡，请按下方示例配置 `mode: auto`、`approvalFlow: evidence` 和当前版本号，并为目标会话选择 `doorman` 预设。

- 审批卡支持能从本地仓库配置核实目标的普通 HTTPS Git 推送，以及原生 `write` 和 `edit`。你可以选择「允许这一次」或「退回 Agent」。
- 插件按会话隔离审批记录。点击允许后会重新核对目标、参数和会话权限。超过 15 分钟或核对不通过时，本次批准作废。
- 证据不足的受管申请会退回 Agent。无人值守时，受管申请会被拒绝。远程调用、嵌套调用和 `apply_patch` 交给 dsh 原生审批。
- 默认复核模型为 `qwen4-max`，关闭思考并使用严格 JSON Schema。模型不能授权执行，放行清单也只做观察记录。

## Install the preview from GitHub / 从 GitHub 安装预览版

In DSH Desktop, open **Plugins → Add plugin** and enter this GitHub spec.
在 DSH 桌面端打开 **插件 → 添加插件**，填入以下地址安装审批卡候选版。

```text
github:morning-cml/dsh-doorman#5b88922a87da2c0b2918cf466d7dfb1c0a96e10f
```

To return to the 0.4.3 preview, use the following spec. 如需回退到 0.4.3，请使用以下地址。

```text
github:morning-cml/dsh-doorman#21031858015a1f1ea9f27e709d262fea60385004
```

## Enable approval cards / 开启审批卡

Edit the profile's `cordis.patch.yml` and restart dsh. The example below targets 0.3.0-rc.1.

```yaml
- id: permission
  name: '@deepseek-ai/dsh-permission-presets'
  config:
    presets:              # restate the three built-in presets; doorman must come after workspace-write
      read-only:
        sandbox: read-only
        approval: ask
      workspace-write:
        sandbox: workspace-write
        approval: ask
      danger-full-access:
        sandbox: danger-full-access
        approval: never
      doorman:
        sandbox: workspace-write
        approval: ask
        name: 门卫自动审批
        description: 保持工作区沙箱，核实提权目标和影响后由你一次性批准。
    defaultPreset: doorman   # optional: new sessions start in doorman (keep it together with the preset above)
- id: dsh-doorman
  name: dsh-doorman
  config:
    mode: auto
    approvalFlow: evidence
    autoModeConfirmedForVersion: 0.3.0-rc.1   # must match the running dsh version exactly
```

With `defaultPreset: doorman` (the same as choosing “门卫自动审批” under dsh Settings → General → Permission) every new
session starts in that preset; to approve by hand in one session, switch that session to `workspace-write`. Existing
sessions keep the preset recorded in their own history — switch each of them once in its permission menu (or type
`/permission doorman`). dsh only applies the default when a session is created, and the plugin does not rewrite
sessions' choices. Sessions on `danger-full-access` never ask for approval, so the plugin has nothing to judge there.
Without the plugin the doorman preset behaves exactly like `workspace-write`. Without `defaultPreset` it has to be listed
after `workspace-write`: dsh then gives new sessions the first preset that matches the default sandbox and approval
policy. The setting cannot ship inside the plugin: a patch layer replaces a row's whole `config`, and the profile's own
`permission` row, applied last, would override it.

See the [design notes](docs/design.zh.md) and [release plan](docs/refactor-plan.zh.md#4--版本验收与发布) for background.
