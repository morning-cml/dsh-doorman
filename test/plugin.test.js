// The plugin entry on a fake dsh: listener order, files it creates, settings, and failure behaviour.
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import { createLog } from '../lib/log.js'
import { EVIDENCE_DSH_VERSIONS, VERIFIED_DSH_VERSIONS, detectDshVersion, installedPluginSkillDirs } from '../lib/dsh-env.js'
import { buildConfigSchema, readSettings } from '../lib/settings.js'
import { readState, recordVersion } from '../lib/state.js'

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'doorman-plugin-test-'))
const workspace = path.join(home, 'ws')
fs.mkdirSync(workspace)
process.env.DSH_HOME = path.join(home, '.dsh')
const { apply, Config } = await import('../index.js')
after(() => fs.rmSync(home, { recursive: true, force: true }))

/** Minimal stand-in for the Cordis event bus (same ordering rules as cordis). */
function fakeContext(services) {
  const hooks = {}
  const disposers = []
  return {
    hooks,
    get: name => services[name],
    inject(names, activate) {
      if (names.every(name => services[name] !== undefined)) activate(this)
    },
    effect(start) { disposers.push(start()) },
    dispose() { for (const stop of disposers.splice(0).reverse()) stop() },
    on(name, listener, options) {
      const list = hooks[name] ??= []
      if ((typeof options === 'object' ? options?.prepend : options) === true) list.unshift(listener)
      else list.push(listener)
      return () => {}
    },
    waterfall(name, ...args) {
      const cbs = [...(hooks[name] ?? [])]
      const inner = args.pop()
      const next = () => (cbs.shift() ?? inner)(...args, next)
      return next()
    },
    emit(name, ...args) {
      for (const cb of hooks[name] ?? []) cb(...args)
    },
  }
}

function permissionMenu() {
  const preset = { sandbox: 'workspace-write', approval: 'ask', name: '🔴 门卫未运行', description: '由 dsh 原生审批。' }
  const permissionPresets = {
    current: () => 'doorman',
    names: ['workspace-write', 'doorman'],
    resolve: key => {
      assert.equal(key, 'doorman')
      return preset
    },
  }
  const ctx = fakeContext({ permissionPresets, sandboxPolicy: { resolve: () => ({ mode: 'workspace-write', workspaceRoot: workspace }) } })
  const changes = []
  ctx.on('permission-presets/catalog-changed', () => changes.push(preset.name))
  return { ctx, preset, changes }
}

const dataDir = path.join(home, '.dsh', 'dsh-doorman')
const readLog = () => {
  const dir = path.join(dataDir, 'logs')
  return fs.readdirSync(dir).flatMap(f => fs.readFileSync(path.join(dir, f), 'utf8').trim().split('\n')).filter(Boolean).map(l => JSON.parse(l))
}
const settle = () => new Promise(resolve => setTimeout(resolve, 10))

test('the plugin sits before the approval prompt and records a full round trip', async () => {
  const ctx = fakeContext({ sandboxPolicy: { resolve: () => ({ mode: 'workspace-write', workspaceRoot: workspace }) } })
  apply(ctx, { approvalFlow: 'legacy' })
  // The UI answerer registers later, without prepend (as dsh's remote bridge does).
  ctx.on('approval/request', async () => 'allowed-once')
  assert.equal(ctx.hooks['approval/request'].length, 2)

  const agent = { id: 'a', session: { header: { id: 'sess', cwd: workspace } } }
  const args = Object.freeze({ command: 'npm install', sandbox_permissions: 'danger-full-access', justification: 'cache' })
  await ctx.waterfall('tools/pre-execute', { callId: 'k1', name: 'pwsh', arguments: args, agent }, async () => ({ kind: 'allow' }))
  const outcome = await ctx.waterfall('approval/request', { agent, toolName: 'pwsh', callId: 'k1', reason: 'escalate sandbox to danger-full-access: cache' }, async () => 'unavailable')
  assert.equal(outcome, 'allowed-once')
  ctx.emit('tools/result', { agent, callId: 'k1', name: 'pwsh' }, { isError: false, content: [], value: { kind: 'foreground', exitCode: 0, timedOut: false, aborted: false, signal: null, stdout: { text: 'ok' }, stderr: { text: '' } } })
  await settle()

  const lines = readLog()
  assert.ok(lines.some(l => l.event === 'startup'))
  const request = lines.find(l => l.event === 'request')
  assert.equal(request.command, 'npm install')
  assert.equal(request.layer, 'model')
  assert.equal(lines.find(l => l.event === 'outcome').outcome, 'allowed-once')
  assert.equal(lines.find(l => l.event === 'result').exitCode, 0)
  // No credentials service in this fake dsh: the review reports a missing key and asks.
  const model = lines.find(l => l.event === 'model')
  assert.equal(model.status, 'no-key')
  assert.equal(model.proposed, 'ask')
  assert.equal(fs.existsSync(path.join(dataDir, 'config.json')), false)
  // The allowlist is looked up and fingerprinted, but only shadows — its file is never written.
  assert.equal(lines.find(l => l.event === 'startup').allowlist.shadow, true)
  assert.equal(request.allowlist.lookup, 'miss')
  assert.equal(request.allowlist.eligible, true)
  assert.ok(request.allowlist.dependsOn.some(d => d.path === path.join(workspace, 'package.json') && d.sha256 === null))
  assert.equal(lines.some(l => l.event.startsWith('allowlist-')), false)
  assert.equal(fs.existsSync(path.join(dataDir, 'allowlist.json')), false)
})

test('auto mode\'s session facts: the permission preset, and whether a person started the current turn', async () => {
  const events = [
    { type: 'turn/start', data: { turn: 1 } },
    { type: 'user/message', data: { source: { kind: 'user', rpcId: 'rpc-1' } } },
    { type: 'turn/end', data: {} },
    { type: 'turn/start', data: { turn: 2 } },
    { type: 'user/message', data: { source: { kind: 'schedule' } } },
    { type: 'user/message', data: { source: { kind: 'tool' } } },
  ]
  const session = { header: { id: 'sched', cwd: workspace }, get seq() { return events.length }, eventAt: seq => events[seq] }
  const permissionPresets = { current: s => (s === session ? 'doorman' : 'workspace-write'), names: ['read-only', 'workspace-write', 'danger-full-access', 'doorman'] }
  const ctx = fakeContext({ sandboxPolicy: { resolve: () => ({ mode: 'workspace-write', workspaceRoot: workspace }) }, permissionPresets })
  apply(ctx, { approvalFlow: 'legacy', mode: 'auto', autoModeConfirmedForVersion: '0.2.1-rc.5' })
  ctx.on('approval/request', async () => 'rejected')
  const agent = { id: 'b', session }
  const ask = async (callId) => {
    const args = Object.freeze({ command: `Write-Output ${callId}`, sandbox_permissions: 'danger-full-access', justification: 'print' })
    await ctx.waterfall('tools/pre-execute', { callId, name: 'pwsh', arguments: args, agent }, async () => ({ kind: 'allow' }))
    await ctx.waterfall('approval/request', { agent, toolName: 'pwsh', callId, reason: 'escalate sandbox to danger-full-access: print' }, async () => 'unavailable')
    return readLog().find(l => l.event === 'request' && l.callId === callId)
  }
  const scheduled = await ask('t1')
  assert.equal(scheduled.preset, 'doorman')
  assert.equal(scheduled.unattended, true)
  assert.equal(scheduled.trigger, 'schedule')
  // Outside dsh the running version cannot be read, so auto mode stays observe and says why.
  assert.deepEqual([scheduled.configuredMode, scheduled.mode], ['auto', 'observe'])
  assert.match(scheduled.modeNote, /还没对照/)
  events.push({ type: 'user/message', data: { source: { kind: 'retry', rpcId: 'retry-1' } } })
  assert.equal((await ask('t-retry')).unattended, undefined)
  events.pop()
  // A person writing in the same turn means someone is watching.
  events.push({ type: 'user/message', data: { source: { kind: 'user', rpcId: 'rpc-2' } } })
  const watched = await ask('t2')
  assert.equal(watched.unattended, undefined)
  // A session log that cannot be read counts as watched too.
  session.eventAt = () => { throw new Error('gone') }
  assert.equal((await ask('t3')).unattended, undefined)
})

test('app-boot, the install manifest and both runtime gates agree on the checked 0.3 releases', () => {
  const boot = path.join(home, 'app-boot')
  fs.mkdirSync(path.join(boot, 'lib'), { recursive: true })
  const checked = ['0.3.0-rc.1', '0.3.0-rc.2', '0.3.0-rc.3', '0.3.0-rc.4', '0.3.0-rc.5']
  for (const version of checked) {
    fs.writeFileSync(path.join(boot, 'package.json'), JSON.stringify({ name: '@deepseek-ai/dsh-app-boot', version }))
    const detected = detectDshVersion(specifier => {
      assert.equal(specifier, '@deepseek-ai/dsh-app-boot')
      return pathToFileURL(path.join(boot, 'lib', 'index.js')).href
    })
    assert.equal(detected, version)
  }
  for (const versions of [VERIFIED_DSH_VERSIONS, EVIDENCE_DSH_VERSIONS]) {
    assert.deepEqual(versions.filter(version => version.startsWith('0.3.')), checked)
  }
  assert.deepEqual(EVIDENCE_DSH_VERSIONS.filter(v => v.startsWith('0.2.')), ['0.2.2-rc.2'])
  const manifest = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  assert.deepEqual(manifest.engines.dsh.split(' || '), ['>=0.2.0-rc.2 <0.3.0-0', ...checked])
})

test('an installed plugin needs exact confirmation on upgrade and never trusts a future version', async () => {
  const root = path.join(home, 'upgrade')
  const modules = path.join(root, 'profiles', 'desktop', 'node_modules')
  const plugin = path.join(modules, 'dsh-doorman')
  const boot = path.join(modules, '@deepseek-ai', 'dsh-app-boot')
  fs.mkdirSync(boot, { recursive: true })
  fs.writeFileSync(path.join(boot, 'index.js'), '')
  for (const file of ['package.json', 'index.js', 'lib']) {
    fs.cpSync(new URL('../' + file, import.meta.url), path.join(plugin, file), { recursive: true })
  }
  const installed = await import(pathToFileURL(path.join(plugin, 'index.js')).href)
  let previousVersion
  for (const [version, confirmed, mode] of [
    ['0.3.0-rc.1', '0.3.0-rc.1', 'auto'],
    ['0.3.0-rc.2', '0.3.0-rc.1', 'observe'],
    ['0.3.0-rc.3', '0.3.0-rc.3', 'auto'],
    ['0.3.0-rc.4', '0.3.0-rc.4', 'auto'],
    ['0.3.0-rc.5', '0.3.0-rc.4', 'observe'],
    ['0.3.0-rc.5', '0.3.0-rc.5', 'auto'],
    ['0.3.0-rc.6', '0.3.0-rc.6', 'observe'],
    ['0.4.0-alpha.1', '0.4.0-alpha.1', 'observe'],
  ]) {
    fs.writeFileSync(path.join(boot, 'package.json'), JSON.stringify({ name: '@deepseek-ai/dsh-app-boot', version, main: 'index.js' }))
    const { ctx, preset, changes } = permissionMenu()
    const fallback = { ...preset }
    installed.apply(ctx, { mode: 'auto', autoModeConfirmedForVersion: confirmed, maxCallsPerHour: 0 })
    const expected = mode === 'auto' ? '🟢 门卫自动审批' : '🟡 门卫仅观察'
    assert.deepEqual(changes, [expected])
    assert.equal(preset.name, expected)
    assert.match(preset.description, mode === 'auto' ? /仍需你批准/ : /原生审批/)
    assert.deepEqual([preset.sandbox, preset.approval], ['workspace-write', 'ask'])
    const logs = path.join(root, 'dsh-doorman', 'logs')
    const events = fs.readdirSync(logs).flatMap(file => fs.readFileSync(path.join(logs, file), 'utf8').trim().split('\n').map(JSON.parse))
    const startup = events.at(-1)
    assert.deepEqual([startup.event, startup.dshVersion, startup.mode], ['startup', version, mode])
    if (previousVersion && previousVersion !== version) {
      const changed = events.at(-2)
      assert.deepEqual([changed.event, changed.mode, changed.note], ['dsh-version-changed', mode, startup.modeNote])
      if (mode === 'observe') assert.ok(preset.description.includes(startup.modeNote))
    } else if (previousVersion === version) {
      assert.equal(events.at(-2).event, 'startup')
    }
    previousVersion = version
    ctx.dispose()
    assert.deepEqual(preset, fallback)
    assert.deepEqual(changes, [expected, fallback.name])
  }
})

test('the menu defaults to red, shows explicit observe and restores red on disable', () => {
  const { ctx, preset, changes } = permissionMenu()
  const fallback = { ...preset }
  apply(ctx, { mode: 'off' })
  assert.deepEqual(preset, fallback)
  assert.deepEqual(changes, [])
  apply(ctx, { mode: 'observe' })
  assert.equal(preset.name, '🟡 门卫仅观察')
  assert.match(preset.description, /只记录/)
  ctx.dispose()
  assert.deepEqual(preset, fallback)
  assert.deepEqual(changes, ['🟡 门卫仅观察', '🔴 门卫未运行'])
})

test('status never changes an incompatible preset or a label replaced by someone else', () => {
  const other = permissionMenu()
  other.preset.sandbox = 'read-only'
  apply(other.ctx, {})
  assert.deepEqual(other.changes, [])
  other.ctx.dispose()
  const { ctx, preset } = permissionMenu()
  apply(ctx, {})
  preset.name = 'Updated externally'
  ctx.dispose()
  assert.equal(preset.name, 'Updated externally')
})

test('a failed approval hook never advertises a running reviewer', () => {
  const { ctx, preset, changes } = permissionMenu()
  const on = ctx.on
  ctx.on = (name, ...args) => {
    if (name === 'approval/request') throw new Error('unavailable')
    return on(name, ...args)
  }
  apply(ctx, {})
  assert.equal(preset.name, '🔴 门卫未运行')
  assert.deepEqual(changes, [])
})

test('a read-only label or a broken catalog subscriber cannot break the approval hook', async () => {
  for (const frozen of [true, false]) {
    const { ctx, preset } = permissionMenu()
    if (frozen) Object.freeze(preset)
    else ctx.on('permission-presets/catalog-changed', () => { throw new Error('client disconnected') })
    apply(ctx, {})
    assert.equal(preset.name, frozen ? '🔴 门卫未运行' : '🟡 门卫仅观察')
    assert.equal(ctx.hooks['approval/request'].length, 1)
    const result = await ctx.waterfall('approval/request', { toolName: 'computer-use' }, async () => 'rejected')
    assert.equal(result, 'rejected')
    ctx.dispose()
    assert.equal(preset.name, '🔴 门卫未运行')
  }
})

test('the live policy root takes precedence over a stale session header after a worktree switch', async () => {
  const session = { id: 'worktree', header: { cwd: home } }
  const ctx = fakeContext({ sandboxPolicy: { resolve: () => ({ mode: 'workspace-write', workspaceRoot: workspace }) } })
  apply(ctx, { maxCallsPerHour: 0 })
  const agent = { session }
  const args = { command: 'npm install', sandbox_permissions: 'danger-full-access', justification: 'cache' }
  await ctx.waterfall('tools/pre-execute', { callId: 'wt', name: 'pwsh', arguments: args, agent }, async () => ({ kind: 'allow' }))
  await ctx.waterfall('approval/request', { agent, toolName: 'pwsh', callId: 'wt', reason: 'escalate sandbox to danger-full-access: cache' }, async () => 'rejected')
  const request = readLog().find(row => row.event === 'request' && row.callId === 'wt')
  assert.equal(request.sessionId, session.id)
  assert.equal(request.cwd, workspace)
  assert.equal(request.facts.workdir, workspace)
})

test('off mode installs no event or credential listeners', () => {
  const ctx = fakeContext({})
  apply(ctx, { mode: 'off' })
  assert.deepEqual(Object.keys(ctx.hooks), [])
})

test('without dsh services the plugin forwards everything unchanged', async () => {
  const ctx = fakeContext({})
  assert.doesNotThrow(() => apply(ctx, undefined))
  ctx.on('approval/request', async () => 'rejected')
  const agent = { id: 'a', session: { header: { id: 's' } } }
  const outcome = await ctx.waterfall('approval/request', { agent, toolName: 'write', callId: 'w', reason: 'escalate sandbox to danger-full-access: x' }, async () => 'unavailable')
  assert.equal(outcome, 'rejected')
})

test('a context whose event registration throws does not break loading', () => {
  const ctx = { get: () => undefined, on: () => { throw new Error('no events here') } }
  assert.doesNotThrow(() => apply(ctx, {}))
})

test('outside dsh there is no schema library, so no settings schema is exported', () => {
  assert.equal(Config, undefined)
})

test('settings: defaults, live references, and invalid values fall back safely', () => {
  const defaults = readSettings(undefined).settings
  assert.equal(defaults.mode, 'observe')
  assert.equal(defaults.model, 'qwen4-max')
  assert.equal(defaults.approvalFlow, 'evidence')
  assert.equal(defaults.baseUrl, 'https://dashscope.aliyuncs.com/compatible-mode/v1')
  assert.deepEqual(defaults.extraBody, { enable_thinking: false })

  const live = value => ({ get: () => value })
  const { settings, problems } = readSettings({
    baseUrl: live('https://dashscope-intl.aliyuncs.com/compatible-mode/v1/'),
    model: live(' qwen-plus '),
    timeoutSeconds: live(30),
    maxCallsPerHour: live(0),
    mode: 'yolo',
    keyName: 'bad name',
  })
  assert.equal(settings.baseUrl, 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1')
  assert.equal(settings.model, 'qwen-plus')
  assert.equal(settings.timeoutSeconds, 30)
  assert.equal(settings.maxCallsPerHour, 0)
  assert.equal(settings.mode, 'observe')
  assert.equal(settings.keyName, 'DSH_DOORMAN_API_KEY')
  assert.deepEqual(problems.sort(), ['keyName', 'mode'])

  for (const bad of [{ baseUrl: 'http://insecure.example/v1' }, { timeoutSeconds: 1 }, { maxCallsPerHour: -5 }, { model: 'rm -rf /' }]) {
    assert.equal(readSettings(bad).problems.length, 1, JSON.stringify(bad))
  }
  assert.equal(readSettings({ baseUrl: 'https://api.example.com/v1' }).settings.extraBody, null)
  assert.deepEqual(readSettings({ extraBodyJson: '{"top_p":0.1}' }).settings.extraBody, { top_p: 0.1 })
  assert.deepEqual(readSettings({ extraBodyJson: 'not json' }).problems, ['extraBodyJson'])
})

test('settings: only the model fields are live-editable; the mode needs a file edit', () => {
  const marks = {}
  const field = name => {
    const node = { name, volatileFlag: false, default() { return node }, volatile() { node.volatileFlag = true; return node } }
    return node
  }
  const z = {
    string: () => field('string'),
    natural: () => field('natural'),
    boolean: () => field('boolean'),
    object: (shape) => { Object.assign(marks, shape); return shape },
  }
  buildConfigSchema(z)
  const editable = Object.entries(marks).filter(([, node]) => node.volatileFlag).map(([key]) => key).sort()
  assert.deepEqual(editable, ['baseUrl', 'maxCallsPerHour', 'model', 'timeoutSeconds'])
  assert.equal(buildConfigSchema(undefined), undefined)
})

test('installedPluginSkillDirs finds other plugins\' skills and skips this plugin', () => {
  const nm = path.join(home, 'nm-test', 'node_modules')
  for (const dir of [
    'dsh-doorman/skills', // this plugin: skipped even if it somehow has one
    '@acme/diagram-dsh/skills/diagram/bin',
    'plain-plugin/skills',
    'no-skills-plugin/lib',
    '.bin', '.pnpm/registry',
  ]) fs.mkdirSync(path.join(nm, dir), { recursive: true })
  const found = installedPluginSkillDirs(path.join(nm, 'dsh-doorman')).map(p => path.relative(nm, p).replace(/\\/g, '/')).sort()
  assert.deepEqual(found, ['@acme/diagram-dsh/skills', 'plain-plugin/skills'])
  // A package directory that is not inside node_modules yields nothing, never throws.
  assert.deepEqual(installedPluginSkillDirs(path.join(home, 'nowhere', 'dsh-doorman')), [])
})

test('state: a dsh version change is reported once', () => {
  const file = path.join(home, 'state-test.json')
  assert.deepEqual(recordVersion(file, '0.2.0-rc.2'), { previous: null, current: '0.2.0-rc.2', changed: false })
  assert.equal(recordVersion(file, '0.2.0-rc.2').changed, false)
  const update = recordVersion(file, '0.2.1-alpha.2')
  assert.equal(update.changed, true)
  assert.equal(update.previous, '0.2.0-rc.2')
  assert.equal(recordVersion(file, '0.2.1-alpha.2').changed, false)
  assert.equal(recordVersion(file, null).changed, false)
  assert.equal(readState(file).versionHistory.length, 2)
})

test('log: monthly files continue in a new part when full', () => {
  const dir = path.join(home, 'log-test')
  const log = createLog({ dir, now: () => new Date(2026, 9, 11), maxFileBytes: () => 300 })
  for (let i = 0; i < 10; i += 1) log.write('x', { i, pad: 'p'.repeat(60) })
  const files = fs.readdirSync(dir).sort()
  assert.ok(files.length >= 2)
  assert.ok(files.every(f => /^decisions-2026-10(-\d+)?\.jsonl$/.test(f)))
  const total = files.flatMap(f => fs.readFileSync(path.join(dir, f), 'utf8').trim().split('\n'))
  assert.equal(total.length, 10)
})
