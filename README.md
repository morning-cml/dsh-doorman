# dsh-doorman

> **Development preview 0.4.3** / **开发预览版 0.4.3**

An unofficial, community-built plugin for [DeepSeek Harness (dsh)](https://github.com/deepseek-ai/deepseek-harness)
that triages sandbox-escalation approval prompts: hard rules, an exact allowlist, and a second-model review,
with the sandbox kept on. It is not affiliated with DeepSeek.

社区成员独立开发的 dsh 非官方插件：在提权审批弹窗出现前，按“硬性规则 → 精确放行清单 → 第二家模型审查”分流，沙箱始终保持开启。

The current code (stage 3b) runs the hard rules, the allowlist and the model review. By default it only observes: every
prompt still reaches the user, and the plugin logs what it would have done. Auto mode acts only when all of these hold:
`mode: auto` in the profile, a dsh version the plugin was checked against and the user confirmed
(`autoModeConfirmedForVersion`), and a session whose permission preset is `doorman`. Then a hard-rule deny or a model deny
is rejected, a model allow is allowed once (after a snapshot of the outside files it changes), and everything else still
goes to the user — except in a turn nobody is watching (a scheduled reminder), where it is rejected instead of left waiting.
The allowlist only shadows: entries are fingerprinted (exact command, place and the hashes of the files it depends on) and
what would be added, hit or blocked is logged, but it never allows anything and `allowlist.json` is never written.

## dsh 0.3.0-rc.1

This preview supports [dsh 0.3.0-rc.1](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.3.0-rc.1).
It reviews direct local `pwsh`, `bash`, `write` and `edit` escalations. Remote calls, nested calls and
`apply_patch` go straight to dsh's native approval channel. The existing 0.2.x compatibility range is unchanged.

升级后默认只观察。需要自动审批时，请在配置中确认当前版本号，并为目标会话选择 `doorman` 预设。
插件按会话分别记录审批和执行结果。模型复核期间如果工作目录、可写范围、权限或复核设置发生变化，
本次自动放行会失效，日志中会记录 `context-changed`。远程调用、嵌套调用和 `apply_patch` 由 dsh 原生审批处理。

## Install the preview from GitHub / 从 GitHub 安装预览版

In DSH Desktop, open **Plugins → Add plugin** and enter this GitHub spec.
在 DSH 桌面端打开 **插件 → 添加插件**，填入以下固定到 0.4.3 的地址。

```text
github:morning-cml/dsh-doorman#21031858015a1f1ea9f27e709d262fea60385004
```

The preview defaults to `observe`. See the [release plan](docs/refactor-plan.zh.md#4--版本验收与发布)
for the new approval card and Qwen4 review. 预览版默认只观察，正式版本按发布计划验收。

## Enable auto mode / 开启自动审批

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
        description: 沙箱照旧；提权申请先由 dsh-doorman 判断，能确定的自动放行或拒绝，其余照常弹给你。
    defaultPreset: doorman   # optional: new sessions start in doorman (keep it together with the preset above)
- id: dsh-doorman
  name: dsh-doorman
  config:
    mode: auto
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

Running other installed plugins' skill scripts is treated like running dsh's own bundled tools; a plain `git push` to a
configured remote is left to the model (force/mirror/delete/ad-hoc-URL pushes are handed to you).
Design notes (Chinese): [docs/design.zh.md](docs/design.zh.md).
