/**
 * dsh-doorman — triage of sandbox-escalation approval prompts.
 *
 * The plugin runs the hard rules, the shadow allowlist, and the model
 * review. Observe mode (the default) sends every request to the user and logs
 * what the plugin would have done next to what the user chose. Auto mode
 * requires a verified, user-confirmed dsh version and the doorman session preset.
 * The evidence flow returns uncertain requests to the agent and requires a native
 * one-shot decision for a documented target. The allowlist only shadows.
 */

import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { EVIDENCE_DSH_VERSIONS, VERIFIED_DSH_VERSIONS, detectDshVersion, findDshHome, installFacts, installedPluginSkillDirs, realProbe } from './lib/dsh-env.js'
import { createHost } from './lib/host.js'
import { createLog } from './lib/log.js'
import { showPresetStatus } from './lib/preset-status.js'
import { createRuntime } from './lib/runtime.js'
import { AUTO_PRESET, buildConfigSchema, readSettings } from './lib/settings.js'
import { readState, recordVersion, writeState } from './lib/state.js'
import { createAllowlist } from './lib/store/allowlist.js'
import { fingerprintOf, hashFileSync } from './lib/store/fingerprint.js'
import { createSnapshots } from './lib/store/snapshots.js'

export const name = 'dsh-doorman'

// dsh's schema library lets the Plugins page edit the model settings live.
// Without it the plugin still runs, with settings read as plain values.
let schemastery
try {
  schemastery = (await import('@deepseek-ai/schemastery')).default
} catch {
  schemastery = undefined
}
let createUserMessage
try {
  const llm = await import('@deepseek-ai/dsh-llm')
  createUserMessage = llm.createUserMessage
} catch {
  createUserMessage = undefined
}
export const Config = (() => {
  try {
    return buildConfigSchema(schemastery)
  } catch {
    // A changed schema library only costs the settings page, never the plugin.
    return undefined
  }
})()

/** Environment names whose values must never be expanded into paths, logs or prompts. */
const SECRET_ENV = /KEY|PASSWORD|SECRET|TOKEN|CREDENTIAL|AUTH|COOKIE|SESSION/i
/** Script files are read up to this size; longer ones are "too long" anyway. */
const READ_LIMIT = 256 * 1024
const SELF_TEST_DELAY_MS = 3000
/** How far back to look for what started the current turn; a longer turn reads as 'unknown'. */
const TURN_SCAN_LIMIT = 5000

/**
 * The Host environment without secrets (dsh strips the same names from agent shells).
 * @param {NodeJS.ProcessEnv} env
 */
function safeEnv(env) {
  const out = {}
  for (const [key, value] of Object.entries(env)) {
    if (typeof value === 'string' && !SECRET_ENV.test(key) && value.length < 4096) out[key] = value
  }
  return out
}

/** Read a text file (up to READ_LIMIT bytes); undefined when it is not a readable file. */
function readText(file, complete = false) {
  let fd
  try {
    const st = complete ? fs.lstatSync(file) : fs.statSync(file)
    if (!st.isFile() || (complete && st.size > READ_LIMIT)) return undefined
    fd = fs.openSync(file, 'r')
    const buffer = Buffer.alloc(Math.min(st.size, READ_LIMIT) + (complete ? 1 : 0))
    let length = 0
    while (length < buffer.length) {
      const count = fs.readSync(fd, buffer, length, buffer.length - length, length)
      if (count === 0) break
      length += count
    }
    if (complete) {
      const current = fs.lstatSync(file)
      const opened = fs.fstatSync(fd)
      if (length !== st.size || current.ino !== st.ino || opened.ino !== st.ino ||
          current.dev !== st.dev || opened.dev !== st.dev ||
          current.size !== st.size || current.mtimeMs !== st.mtimeMs || !current.isFile()) return undefined
    }
    const text = buffer.subarray(0, length).toString('utf8').replace(/^\uFEFF/, '')
    return complete && /[\u0000\uFFFD]/.test(text) ? undefined : text
  } catch {
    return undefined
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch { /* ignore */ }
    }
  }
}

function notifyRetry(agent, reason) {
  if (typeof createUserMessage !== 'function' || typeof agent?.inject !== 'function') {
    throw new Error('DSH Agent retry notice is unavailable')
  }
  agent.inject(createUserMessage({
    source: { kind: 'plugin:dsh-doorman' },
    content: [{
      type: 'text',
      text: '门卫退回了本次提权，命令没有执行。' + reason +
        '请保持工作区沙箱，优先改用沙箱内的方式。若任务仍需要额外授权，先核实目标和影响，再提交范围更窄的新请求。请勿原样重复申请。',
    }],
  }))
}

/** A short description of the OS and shell, for the reviewer. */
function osLabel() {
  if (process.platform === 'win32') {
    const build = Number(os.release().split('.')[2] ?? 0)
    const programFiles = process.env.ProgramFiles ?? 'C:\\Program Files'
    const ps7 = fs.existsSync(path.join(programFiles, 'PowerShell', '7', 'pwsh.exe'))
    return `${build >= 22000 ? 'Windows 11' : 'Windows 10'}, ${ps7 ? 'PowerShell 7' : 'Windows PowerShell 5.1'}`
  }
  if (process.platform === 'darwin') return `macOS ${os.release()}, zsh/bash`
  return `${os.type()} ${os.release()}, bash`
}

/**
 * The session facts the rules need, read from dsh services at request time.
 * @param {any} ctx
 * @param {any} agent
 */
function sessionInfo(ctx, agent) {
  const session = agent?.session
  if (session === undefined || session === null) return undefined
  const policyService = ctx.get('sandboxPolicy')
  if (policyService === undefined || typeof policyService.resolve !== 'function') return undefined
  const policy = policyService.resolve({ session })
  let cwd
  try {
    const directories = ctx.get('workingDirectory')
    if (directories !== undefined && typeof directories.get === 'function') cwd = directories.get(session)
  } catch {
    cwd = undefined
  }
  return {
    sessionId: session.id ?? session.header?.id,
    sandboxMode: policy?.mode,
    workspaceRoot: policy?.workspaceRoot,
    // dsh 0.2.2+: directories the sandbox lets the agent write besides the workspace.
    extraWritableRoots: Array.isArray(policy?.additionalWritableRoots) ? policy.additionalWritableRoots.filter(r => typeof r === 'string') : [],
    // A worktree switch moves the live sandbox boundary, not the original header.
    cwd: typeof cwd === 'string' ? cwd : (policy?.workspaceRoot ?? session.header?.cwd),
    ...permissionPreset(ctx, session),
    origin: typeof session.header?.origin === 'string' ? session.header.origin : undefined,
    trigger: turnTrigger(session),
  }
}

/**
 * The session's permission preset, and whether the plugin's own preset is configured at all.
 * Undefined values when dsh has no preset service or it cannot answer.
 * @param {any} ctx
 * @param {any} session
 */
function permissionPreset(ctx, session) {
  try {
    const presets = ctx.get('permissionPresets')
    if (presets === undefined || typeof presets.current !== 'function') return { preset: undefined, presetConfigured: undefined }
    const current = presets.current(session)
    let configured
    try {
      configured = Array.isArray(presets.names) ? presets.names.includes(AUTO_PRESET) : undefined
    } catch {
      configured = undefined
    }
    return { preset: typeof current === 'string' ? current : undefined, presetConfigured: configured }
  } catch {
    return { preset: undefined, presetConfigured: undefined }
  }
}

/**
 * What started the session's current turn: 'human' when a person wrote in it (a message sent from
 * dsh's client carries its request id), 'schedule' when only a scheduled reminder did, 'other' for
 * anything else (a finished background job, another agent), 'unknown' when the log cannot be read.
 * @param {any} session
 * @returns {'human' | 'schedule' | 'other' | 'unknown'}
 */
function turnTrigger(session) {
  try {
    if (typeof session.eventAt !== 'function') return 'unknown'
    const end = Number(session.seq)
    if (!Number.isSafeInteger(end)) return 'unknown'
    let scheduled = false
    for (let seq = end - 1; seq >= 0 && seq >= end - TURN_SCAN_LIMIT; seq -= 1) {
      const event = session.eventAt(seq)
      if (event?.type === 'turn/start') return scheduled ? 'schedule' : 'other'
      if (event?.type !== 'user/message') continue
      const source = event.data?.source
      if ((source?.kind === 'user' || source?.kind === 'retry') && typeof source.rpcId === 'string') return 'human'
      if (source?.kind === 'schedule') scheduled = true
    }
  } catch {
    // An unreadable log: unknown, which counts as someone watching.
  }
  return 'unknown'
}

/**
 * Plugin entry.
 * @param {any} ctx - the Cordis plugin context.
 * @param {any} config - this row's config (plain values or dsh volatile references).
 */
export function apply(ctx, config) {
  let log = { write: () => {} }
  try {
    const packageDir = path.dirname(fileURLToPath(import.meta.url))
    const { dshHome, source } = findDshHome(packageDir)
    const dataDir = path.join(dshHome, 'dsh-doorman')
    const stateFile = path.join(dataDir, 'state.json')
    log = createLog({ dir: path.join(dataDir, 'logs') })

    const getSettings = () => readSettings(config).settings
    const reportProblems = (when) => {
      const { problems } = readSettings(config)
      if (problems.length > 0) log.write('settings-problem', { when, problems, note: '这些设置的值无效，已改用默认值' })
    }

    const dshVersion = detectDshVersion(specifier => import.meta.resolve(specifier))
    const dshVersionVerified = dshVersion !== null && VERIFIED_DSH_VERSIONS.includes(dshVersion)
    const version = recordVersion(stateFile, dshVersion)

    const host = createHost({
      platform: process.platform,
      home: os.homedir(),
      env: safeEnv(process.env),
      dshHome,
      dataDir,
      installDir: packageDir,
      execPath: process.execPath,
      tempDirs: [os.tmpdir()],
      pluginSkillDirs: installedPluginSkillDirs(packageDir),
      probe: realProbe,
    })
    const getKey = async (keyName) => {
      const credentials = ctx.get('credentials')
      if (credentials === undefined || typeof credentials.resolve !== 'function') return undefined
      const hit = await credentials.resolve(keyName)
      return typeof hit?.value === 'string' && hit.value.trim() !== '' ? hit.value : undefined
    }
    // The allowlist only shadows (in memory, never written): auto mode acts on the hard rules and the model alone.
    const allowlist = createAllowlist({ file: path.join(dataDir, 'allowlist.json'), pathKey: p => host.tools.key(p), shadow: true })
    const snapshots = createSnapshots({ dir: path.join(dataDir, 'snapshots') })
    const runtime = createRuntime({
      host,
      getSettings,
      log,
      dshVersion,
      dshVersionVerified,
      sessionInfo: agent => sessionInfo(ctx, agent),
      getKey,
      readText,
      readEvidenceText: file => readText(file, true),
      evidenceAvailable: EVIDENCE_DSH_VERSIONS.includes(dshVersion),
      notifyRetry,
      osLabel: osLabel(),
      allowlist,
      fingerprint: input => fingerprintOf({ ...input, host, hashFile: hashFileSync, readText }),
      snapshots,
      autoAvailable: true,
    })

    let pluginVersion = null
    try {
      pluginVersion = JSON.parse(fs.readFileSync(path.join(packageDir, 'package.json'), 'utf8')).version ?? null
    } catch {
      pluginVersion = null
    }
    const current = runtime.mode()
    const settings = getSettings()
    if (version.changed) {
      log.write('dsh-version-changed', {
        from: version.previous,
        to: version.current,
        verifiedByPlugin: dshVersionVerified,
        mode: current.effective,
        ...(current.note ? { note: current.note } : {}),
      })
    }
    log.write('startup', {
      pluginVersion,
      dshVersion,
      dshVersionVerified,
      platform: process.platform,
      dshHome,
      dshHomeSource: source,
      dataDir,
      settingsSchema: Config !== undefined,
      mode: current.effective,
      configuredMode: current.configured,
      ...(current.note ? { modeNote: current.note } : {}),
      // Auto mode further needs this permission preset in the session.
      ...(current.effective === 'auto' ? { autoPreset: AUTO_PRESET } : {}),
      model: settings.model,
      baseUrl: settings.baseUrl,
      allowlist: allowlist.stats(),
      install: installFacts(packageDir),
    })
    reportProblems('startup')
    // This setting is non-volatile. A disabled plugin need not retain tool
    // arguments, subscribe to event streams, or schedule a connection check.
    if (current.effective === 'off') return

    ctx.on('tools/pre-execute', (exec, next) => {
      try {
        runtime.onPreExecute(exec)
      } catch (error) {
        log.write('error', { where: 'pre-execute', message: error instanceof Error ? error.message : String(error) })
      }
      return next()
    }, { prepend: true })

    ctx.on('tools/result', (exec, result) => {
      try {
        runtime.onResult(exec, result)
      } catch (error) {
        log.write('error', { where: 'result', message: error instanceof Error ? error.message : String(error) })
      }
    })

    ctx.on('approval/request', (req, next) => runtime.onApproval(req, next), { prepend: true })

    // Connection check: after the key or the model settings change, and once per new setting combination.
    let timer = null
    const fingerprint = () => {
      const s = getSettings()
      return createHash('sha256').update(`${s.baseUrl}\n${s.model}\n${s.keyName}`).digest('hex').slice(0, 16)
    }
    const schedule = (trigger) => {
      if (getSettings().mode === 'off') return
      if (timer !== null) clearTimeout(timer)
      timer = setTimeout(() => {
        timer = null
        const print = fingerprint()
        runtime.selfTest(trigger).then((result) => {
          writeState(stateFile, { ...readState(stateFile), lastSelfTest: { fingerprint: print, status: result.status, at: new Date().toISOString() } })
        }, () => {})
      }, SELF_TEST_DELAY_MS)
      timer.unref?.()
    }
    if (typeof ctx.effect === 'function') ctx.effect(() => () => { if (timer !== null) clearTimeout(timer) })
    ctx.on('credentials/reference-updated', (ref) => {
      try {
        if (String(ref) === getSettings().keyName) schedule('key-changed')
      } catch {
        // ignore
      }
    })
    ctx.on('loader/volatile-update', (paths) => {
      try {
        const s = getSettings()
        log.write('settings-changed', { paths, model: s.model, baseUrl: s.baseUrl, timeoutSeconds: s.timeoutSeconds, maxCallsPerHour: s.maxCallsPerHour })
        reportProblems('settings-changed')
        schedule('settings-changed')
      } catch {
        // ignore
      }
    })
    const last = readState(stateFile).lastSelfTest
    if (last?.fingerprint !== fingerprint() || last?.status !== 'ok') schedule('startup')
    showPresetStatus(ctx, current, settings.approvalFlow, log)
  } catch (error) {
    // Loading failed: stay out of the way. Approvals keep going to the user unchanged.
    log.write('error', { where: 'startup', message: error instanceof Error ? error.message : String(error) })
  }
}
