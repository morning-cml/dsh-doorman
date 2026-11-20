# dsh-doorman

> **Development preview (0.4.2).** / **开发预览版（0.4.2）。**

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
It loads on dsh 0.2.x (`engines.dsh`: `>=0.2.0-rc.2 <0.3.0-0`) and was checked against the dsh 0.2.0-rc.2,
0.2.1-rc.1 … rc.5 and 0.2.2-rc.1 … rc.2 sources. On 0.2.2 the `apply_patch` file tool is not
judged: its escalations reach the user unchanged.

## Install the preview from GitHub / 从 GitHub 安装预览版

In DSH Desktop, open **Plugins → Add plugin** and enter this GitHub spec.
在 DSH 桌面端打开 **插件 → 添加插件**，填入以下地址。地址固定到已有的 0.4.2 提交。

```text
github:morning-cml/dsh-doorman#d7391812b1a0f74b7df47ba793487bd4671e5291
```

The preview defaults to `observe`. See the [release plan](docs/refactor-plan.zh.md#4--版本验收与发布)
for the new approval card and Qwen4 review. 预览版默认只观察，正式版本按发布计划验收。

Turning auto mode on (both edits go in the profile's `cordis.patch.yml`, which the agent cannot change; restart dsh after):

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
    autoModeConfirmedForVersion: 0.2.2-rc.2   # the running dsh version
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
