/**
 * The stateful glue between dsh's events and the pure decision code:
 * remembers each watched tool call's arguments (tools/pre-execute), recent
 * failed calls per session (tools/result), and handles approval requests
 * (approval/request). dsh-specific lookups are injected so this module can be
 * tested with a fake event bus.
 *
 * Observe mode: every approval request goes on to the user. For a request that
 * passes the hard rules the model review runs alongside the prompt (never
 * delaying it), and its verdict is logged next to the user's choice.
 *
 * Auto mode — only on a dsh version the plugin was checked against and the user
 * confirmed, and only in a session whose permission preset is the plugin's —
 * uses the hard rules, evidence binding and model review. Evidence that cannot be
 * confirmed is returned to the agent. A documented action can receive the user's
 * native one-shot approval. The legacy flow keeps the 0.4.2 model allow and
 * write-before-snapshot behavior.
 *
 * The allowlist only shadows, in both modes: it never allows by itself. After
 * an escalated call finishes, its result is checked (deterministic signals, and
 * for an auto-allowed command what changed in the outside directories listed
 * before it ran) to decide what the allowlist would learn: a clean,
 * model-approved, eligible command would be added; a listed one that
 * misbehaved would be blocked. That is logged, never written.
 */

import { randomUUID } from 'node:crypto'
import path from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { approvalEvidence, cardDisplay } from './approval-card.js'
import { WATCHED_TOOLS, decide } from './engine.js'
import { createLimiter } from './model/limiter.js'
import { buildPayload, sanitizerFor, selfTestPayload } from './model/payload.js'
import { review as defaultReview } from './model/review.js'
import { actionFor } from './model/verdict.js'
import { detectInjection } from './rules/injection.js'
import { M } from './rules/messages.js'
import { AUTO_PRESET } from './settings.js'
import { capture, compareListings, listDirs } from './store/snapshots.js'
import { clip } from './text.js'

const MAX_CALLS = 500
const MAX_FAILURES_PER_SESSION = 5
const FAILURE_WINDOW_MS = 10 * 60 * 1000
const APPROVAL_LIFETIME_MS = 15 * 60 * 1000
const UNVERIFIABLE_RULES = new Set(['ask.injection', 'ask.too-complex', 'ask.unusual-path', 'ask.unknown-delete-target', 'ask.write-then-run'])
/** Output that says access was refused, in English or Chinese, even when the command itself exited 0. */
const ACCESS_DENIED = /access (is )?denied|access to the path|permission denied|operation not permitted|unauthorizedaccess|permissiondenied|\beperm\b|\beacces\b|拒绝访问|访问被拒绝|没有权限|权限不足/i

/**
 * @typedef {object} SessionFacts
 * @property {string | undefined} sessionId
 * @property {string | undefined} sandboxMode
 * @property {string | undefined} workspaceRoot
 * @property {string[]} [extraWritableRoots]
 * @property {string | undefined} cwd
 * @property {string | undefined} [preset] - the session's permission preset.
 * @property {boolean | undefined} [presetConfigured] - whether the plugin's preset is in the preset table.
 * @property {string | undefined} [origin] - 'subagent' for a delegated child session.
 * @property {'human' | 'schedule' | 'other' | 'unknown'} [trigger] - what started the current turn.
 */

/**
 * @typedef {object} RuntimeOptions
 * @property {ReturnType<import('./host.js').createHost>} host
 * @property {() => ReturnType<import('./settings.js').readSettings>['settings']} getSettings
 * @property {{ write(event: string, data?: object): void }} log
 * @property {string | null} dshVersion
 * @property {boolean} [dshVersionVerified] - whether the plugin was checked against this dsh version.
 * @property {(agent: any) => SessionFacts | undefined} sessionInfo
 * @property {(keyName: string) => Promise<string | undefined>} getKey
 * @property {(file: string) => string | undefined} readText
 * @property {(file: string) => string | undefined} [readEvidenceText]
 * @property {boolean} [evidenceAvailable]
 * @property {(agent: any, reason: string) => void} [notifyRetry]
 * @property {string} osLabel
 * @property {typeof fetch} [fetchImpl]
 * @property {typeof defaultReview} [reviewImpl]
 * @property {ReturnType<import('./store/allowlist.js').createAllowlist>} [allowlist] - layer 2; without it the layer is skipped.
 * @property {(input: { tool: string, args: any, facts: any, workspaceRoot: string | undefined }) => import('./store/fingerprint.js').Fingerprint} [fingerprint]
 * @property {{ save(record: object): { file: string, bytes: number } }} [snapshots] - where auto mode keeps its snapshots; without it none are taken.
 * @property {boolean} [autoAvailable] - whether this build may act on decisions.
 * @property {() => number} [now]
 */

/**
 * One escalated call between its approval request and its result.
 * @typedef {object} Tracked
 * @property {string} id - the request id in the log.
 * @property {string | undefined} workdir - the directory the rules assumed.
 * @property {string} layer - the layer that judged it.
 * @property {import('./store/fingerprint.js').Fingerprint | undefined} fingerprint
 * @property {boolean} shadowHit - a shadow allowlist entry matched (the call still went to the model).
 * @property {any} [verdict] - the model review's result, once it is in.
 * @property {string} [outcome] - what was answered (by the user, or by the plugin in auto mode).
 * @property {import('./store/snapshots.js').DirListing[]} [listing] - outside directories listed before an auto-allowed call.
 * @property {ReturnType<typeof compareListings>} [outsideChanges] - what changed there afterwards.
 * @property {ReturnType<typeof summarizeResult>} [summary] - the finished call's signals.
 * @property {boolean} [workdirMatches]
 * @property {boolean} done - the post-check ran.
 */

/**
 * Everything one approval request needs after its synchronous evaluation.
 * @typedef {object} Plan
 * @property {string} id
 * @property {number} startedAt
 * @property {'observe' | 'auto'} mode - the mode for this request.
 * @property {'pass' | 'ask' | 'reject' | 'review'} action - what auto mode does next ('pass': never decided by the plugin).
 * @property {string} layer
 * @property {boolean} unattended - nobody is watching this session's turn.
 * @property {{ payload: object, settings: any } | null} review
 * @property {Tracked | null} tracked
 * @property {string | undefined} toolName
 * @property {SessionFacts | undefined} session
 * @property {import('./engine.js').Decision} decision
 * @property {{ args: any, tracked?: Tracked } | undefined} record
 * @property {boolean} evidenceFlow
 * @property {ReturnType<typeof approvalEvidence>} evidence
 */

/**
 * Error text for logs.
 * @param {unknown} error
 */
function message(error) {
  try {
    return clip(error instanceof Error ? `${error.name}: ${error.message}` : String(error), 600)
  } catch {
    return 'unprintable error'
  }
}

/**
 * Deterministic signals of a finished tool call. A shell command that went to the background
 * (`background`, or `promoted` after its foreground wait) has no exit code yet: it is reported
 * with its job id and `exitCode` stays undefined.
 * @param {any} result
 */
export function summarizeResult(result) {
  const value = result && typeof result.value === 'object' && result.value !== null ? result.value : undefined
  const text = Array.isArray(result?.content)
    ? result.content.filter(b => b && b.type === 'text' && typeof b.text === 'string').map(b => b.text).join('\n')
    : ''
  const output = value?.kind === 'foreground'
    ? [value.stdout?.text ?? '', value.stderr?.text ?? ''].filter(Boolean).join('\n[stderr]\n')
    : text
  const kind = typeof value?.kind === 'string' ? value.kind : undefined
  return {
    isError: result?.isError === true,
    errorMessage: result?.isError ? clip(result?.error?.message ?? text, 600) : undefined,
    ...(typeof result?.error?.code === 'string' ? { errorCode: result.error.code } : {}),
    ...(kind !== undefined ? { kind } : {}),
    ...(typeof value?.jobId === 'string' ? { jobId: value.jobId } : {}),
    // dsh 0.2.1+ reports the directory a shell command actually ran in.
    ...(typeof value?.cwd === 'string' ? { ranIn: value.cwd } : {}),
    exitCode: value?.exitCode,
    timedOut: value?.timedOut === true,
    aborted: value?.aborted === true,
    killed: typeof value?.signal === 'string' || typeof value?.stopped === 'string',
    sandboxDenied: value?.sandbox?.denied === true || text.includes('[sandbox: file access denied'),
    accessDenied: ACCESS_DENIED.test(output) || ACCESS_DENIED.test(text),
    outputTail: clip(output, 1500),
  }
}

/** Whether a finished call failed (including commands that caught the refusal themselves and exited 0). */
function failed(summary) {
  return summary.isError || summary.timedOut || summary.aborted || summary.killed || summary.sandboxDenied || summary.accessDenied
    || (summary.exitCode !== undefined && summary.exitCode !== 0)
}

function isUnattended(session) {
  return session?.origin === 'subagent' || session?.trigger === 'schedule'
}

/**
 * What the deterministic post-check finds wrong with a finished escalated call (design §2 事后检查 1 and 5):
 * not allowed, an error, a timeout or kill, a refusal, a non-zero exit, no exit code at all (it went to
 * the background), a different directory than the rules assumed, or existing entries gone from an
 * outside directory listed before it ran. Empty means clean.
 * @param {Pick<Tracked, 'outcome' | 'summary' | 'workdirMatches' | 'outsideChanges'>} tracked
 * @returns {string[]}
 */
export function postCheckProblems({ outcome, summary, workdirMatches, outsideChanges }) {
  const problems = []
  if (outcome !== 'allowed-once') problems.push(`not-allowed:${outcome ?? 'unknown'}`)
  if (summary === undefined) return [...problems, 'no-result']
  if (summary.isError) problems.push('error')
  if (summary.timedOut) problems.push('timeout')
  if (summary.aborted) problems.push('aborted')
  if (summary.killed) problems.push('killed')
  if (summary.sandboxDenied) problems.push('sandbox-denied')
  if (summary.accessDenied) problems.push('access-denied')
  if (summary.exitCode === undefined) problems.push(`no-exit-code${summary.kind !== undefined ? `:${summary.kind}` : ''}`)
  else if (summary.exitCode !== 0) problems.push(`exit-code:${summary.exitCode}`)
  if (workdirMatches === false) problems.push('ran-elsewhere')
  if (outsideChanges !== undefined && outsideChanges.deleted > 0) problems.push(`outside-deleted:${outsideChanges.deleted}`)
  return problems
}

/** What a watched call is about, for logs. */
function describeArgs(tool, args) {
  if (args === null || typeof args !== 'object') return {}
  if (tool === 'pwsh' || tool === 'bash') {
    return {
      command: clip(args.command, 20000),
      workdirArg: args.workdir,
      ...(typeof args.description === 'string' ? { description: clip(args.description, 300) } : {}),
    }
  }
  if (tool === 'write') {
    return { filePath: args.file_path, contentLength: typeof args.content === 'string' ? args.content.length : undefined, contentHead: clip(args.content, 500) }
  }
  if (tool === 'edit') {
    return { filePath: args.file_path, replaceAll: args.replace_all === true, oldHead: clip(args.old_string, 300), newHead: clip(args.new_string, 300) }
  }
  return {}
}

/** The loggable part of a review result. */
function summarizeReview(result) {
  const out = { status: result.status }
  for (const key of ['decision', 'risk', 'explanation', 'latencyMs', 'usage', 'model', 'kind', 'message', 'httpStatus', 'raw']) {
    if (result[key] !== undefined) out[key] = result[key]
  }
  return out
}

/**
 * Create the runtime.
 * @param {RuntimeOptions} options
 */
export function createRuntime({ host, getSettings, log, dshVersion, dshVersionVerified = false, sessionInfo, getKey, readText, readEvidenceText = readText, evidenceAvailable = false, notifyRetry, osLabel, fetchImpl, reviewImpl = defaultReview, allowlist, fingerprint, snapshots, autoAvailable = false, now = () => Date.now() }) {
  // Scope calls and recent failures to the live Session. Its entire history can
  // be collected when dsh releases it, even when a result never arrives.
  /** @typedef {{ name: string, args: any, token?: symbol, nested: boolean, remote: boolean, ambiguousCount?: number, tracked?: Tracked }} Call */
  /** @type {WeakMap<object, { calls: Map<string, Call>, failures: any[] }>} */
  const sessions = new WeakMap()
  const limiter = createLimiter(now)
  // Event names say "would" while the allowlist only shadows.
  const would = name => (allowlist?.shadow === false ? `allowlist-${name}` : `allowlist-would-${name}`)

  /**
   * The mode set for the whole plugin right now (each session may still run observe-only).
   * @returns {{ configured: string, effective: 'observe' | 'auto' | 'off', note?: string }}
   */
  function mode(settings = getSettings()) {
    if (settings.mode === 'off') return { configured: 'off', effective: 'off' }
    if (settings.mode === 'auto') {
      if (!autoAvailable) return { configured: 'auto', effective: 'observe', note: '这个版本没有打开自动模式，按只观察运行' }
      if (settings.approvalFlow === 'evidence' && !evidenceAvailable) {
        return { configured: 'auto', effective: 'observe', note: '当前 dsh 版本的新版审批卡接口尚未核实，按只观察运行' }
      }
      if (dshVersion === null || !dshVersionVerified) {
        return { configured: 'auto', effective: 'observe', note: `插件还没对照 dsh ${dshVersion ?? '（版本未知）'} 的源码核实过，自动退回只观察` }
      }
      if (settings.autoModeConfirmedForVersion !== dshVersion) {
        return { configured: 'auto', effective: 'observe', note: `dsh 版本 ${dshVersion} 还没确认过（autoModeConfirmedForVersion），自动退回只观察` }
      }
      return { configured: 'auto', effective: 'auto' }
    }
    return { configured: settings.mode, effective: 'observe' }
  }

  /**
   * Narrow the plugin-wide mode to one session: auto only where the user picked the plugin's preset.
   * @param {ReturnType<typeof mode>} current
   * @param {SessionFacts | undefined} session
   */
  function sessionMode(current, session) {
    if (current.effective !== 'auto') return current
    if (session?.preset === AUTO_PRESET && session.presetConfigured !== false) return current
    let note
    if (session?.preset === undefined) note = '读不到本会话的权限预设，按只观察运行'
    else if (session.presetConfigured === false) note = `权限预设里还没有“${AUTO_PRESET}”（门卫自动审批，见使用说明），按只观察运行`
    else note = `本会话的权限是“${session.preset}”，不是“${AUTO_PRESET}”（门卫自动审批），按只观察运行`
    return { configured: current.configured, effective: 'observe', note }
  }

  /** @param {any} exec */
  function onPreExecute(exec) {
    if (exec === null || typeof exec !== 'object' || !WATCHED_TOOLS.includes(exec.name)) return
    const session = exec.agent?.session
    if (!session || typeof exec.callId !== 'string' || !exec.callId) return
    if (!sessions.has(session)) sessions.set(session, { calls: new Map(), failures: [] })
    const { calls } = sessions.get(session)
    const existing = calls.get(exec.callId)
    if (existing) {
      // An approval carries no execution token. Never guess between simultaneous
      // calls with the same id, even if one of them finishes before the prompt.
      existing.ambiguousCount = (existing.ambiguousCount ?? 1) + 1
      return
    }
    if (calls.size >= MAX_CALLS) return
    // Keep the id and token for collision detection, but no foreign arguments.
    const remote = exec.host !== undefined
    const nested = exec.parent !== undefined || (exec.rootCallId !== undefined && exec.rootCallId !== exec.callId)
    calls.set(exec.callId, {
      name: exec.name,
      token: exec.token,
      remote,
      nested,
      args: remote || nested ? undefined : exec.arguments,
    })
  }

  function pendingCall(req) {
    const call = sessions.get(req?.agent?.session)?.calls.get(req?.callId)
    return call?.ambiguousCount ? undefined : call
  }

  /**
   * @param {any} exec
   * @param {any} result
   */
  function onResult(exec, result) {
    const state = sessions.get(exec?.agent?.session)
    const record = state?.calls.get(exec?.callId)
    if (record === undefined) return
    if (record.ambiguousCount) {
      if (--record.ambiguousCount === 0) state.calls.delete(exec.callId)
      return
    }
    if (record.token !== exec.token) return
    state.calls.delete(exec.callId)
    if (record.remote || record.nested || record.args === undefined) return
    const request = record.tracked
    if (!request && typeof record.args?.sandbox_permissions === 'string') return
    const summary = summarizeResult(result)
    if (request !== undefined) {
      // The rules judged relative paths against `workdir`; dsh reports where the command really ran.
      const checked = summary.ranIn !== undefined && request.workdir !== undefined
        ? { workdirMatches: host.tools.key(summary.ranIn) === host.tools.key(request.workdir) }
        : {}
      if (request.listing !== undefined) {
        try {
          request.outsideChanges = compareListings(request.listing, listDirs(request.listing.map(l => l.path)))
        } catch (error) {
          log.write('error', { where: 'snapshot-after', id: request.id, message: message(error) })
        }
      }
      log.write('result', { id: request.id, callId: exec.callId, tool: record.name, ...summary, ...checked, ...(request.outsideChanges ? { outsideChanges: request.outsideChanges } : {}) })
      request.summary = summary
      request.workdirMatches = checked.workdirMatches
      postCheck(request)
      return
    }
    if (!failed(summary)) return
    const list = state.failures
    // The reviewer needs only the failed command or path, never a retained file body.
    const args = { command: record.args?.command, file_path: record.args?.file_path }
    list.push({ tool: record.name, args, at: now(), summary })
    while (list.length > MAX_FAILURES_PER_SESSION) list.shift()
  }

  /**
   * The most recent failed, non-escalated call of the same tool in this session that is related to
   * this request: the same command, or one touching the same outside path. Unrelated failures are
   * left out rather than shown as misleading context.
   */
  function previousFailure(session, tool, args, facts) {
    const list = (sessions.get(session)?.failures ?? []).filter(f => f.tool === tool && now() - f.at <= FAILURE_WINDOW_MS)
    if (list.length === 0) return undefined
    const shell = tool === 'pwsh' || tool === 'bash'
    const same = f => shell
      ? String(f.args?.command ?? '').trim() === String(args?.command ?? '').trim()
      : f.args?.file_path === args?.file_path
    const paths = [...(facts?.outsidePaths ?? []), ...(facts?.target ? [facts.target] : [])]
      .filter(p => typeof p === 'string' && p.length > 3)
      .map(p => p.toLowerCase())
    const related = (f) => {
      const text = `${f.args?.command ?? f.args?.file_path ?? ''}\n${f.summary.outputTail ?? ''}`.toLowerCase()
      return paths.some(p => text.includes(p) || text.includes(p.replace(/\\/g, '/')))
    }
    const pick = [...list].reverse().find(same) ?? [...list].reverse().find(related)
    if (pick === undefined) return undefined
    return {
      sameCommand: same(pick),
      secondsAgo: Math.round((now() - pick.at) / 1000),
      ...(tool === 'pwsh' || tool === 'bash' ? { command: clip(pick.args?.command, 4000) } : { filePath: pick.args?.file_path }),
      ...pick.summary,
    }
  }

  /**
   * Run the synchronous layers for one request and log it.
   * @returns {Plan | null} null when the plugin is off.
   */
  function evaluate(req, id, startedAt) {
    const settings = getSettings()
    const global = mode(settings)
    if (global.effective === 'off') return null
    const toolName = req?.toolName
    const record = WATCHED_TOOLS.includes(toolName) ? pendingCall(req) : undefined
    // Looking up a session scans its turn history. Only direct local calls need it.
    const session = record?.args && record.name === toolName ? sessionInfo(req.agent) : undefined
    const decision = decide({ toolName, reason: req?.reason, record, session, host, allowlist, fingerprint })
    const outOfScope = decision.layer === 'out-of-scope'
    const current = outOfScope ? global : sessionMode(global, session)
    const evidenceFlow = settings.approvalFlow === 'evidence'
    const unattended = !outOfScope && isUnattended(session)
    const rejectUnattended = evidenceFlow && unattended && current.effective === 'auto'
    /** @type {Plan} */
    const plan = {
      id,
      startedAt,
      mode: current.effective === 'auto' ? 'auto' : 'observe',
      action: outOfScope ? 'pass' : decision.action,
      layer: decision.layer,
      unattended,
      review: null,
      tracked: null,
      toolName,
      session,
      decision,
      record,
      evidenceFlow,
      evidence: undefined,
    }
    const entry = {
      id,
      tool: toolName,
      callId: req?.callId,
      mode: current.effective,
      configuredMode: current.configured,
      ...(current.note ? { modeNote: current.note } : {}),
      scope: decision.scope,
      layer: decision.layer,
      proposed: decision.action,
    }
    // Native-only approvals (including computer use) can carry private details.
    if (!outOfScope) {
      const prior = previousFailure(req.agent.session, toolName, record?.args, decision.hard?.facts)
      if (evidenceFlow && !rejectUnattended && decision.layer !== 'contaminated' && decision.layer !== 'hard-deny' &&
          !decision.hard?.findings.some(finding => UNVERIFIABLE_RULES.has(finding.rule))) {
        plan.evidence = evidenceFor(toolName, record, session, decision.hard?.facts)
      }
      Object.assign(entry, {
        sessionId: session?.sessionId,
        workspaceRoot: session?.workspaceRoot,
        ...(session?.extraWritableRoots?.length ? { extraWritableRoots: session.extraWritableRoots } : {}),
        cwd: session?.cwd,
        ...(session?.preset !== undefined ? { preset: session.preset } : {}),
        ...(unattended ? { unattended: true, trigger: session?.trigger, origin: session?.origin } : {}),
        ...describeArgs(toolName, record?.args),
        justification: clip(record?.args?.justification, 2000),
        contaminatedBy: decision.contaminatedBy ?? undefined,
        findings: decision.hard?.findings ?? [],
        facts: compactFacts(decision.hard?.facts),
        previousFailure: prior,
        ...describeAllowlist(decision),
        ...(evidenceFlow ? { evidence: plan.evidence?.kind ?? 'missing' } : {}),
      })
      if (rejectUnattended) {
        entry.proposed = 'reject'
      } else if (decision.layer === 'hard-pass' && settings.maxCallsPerHour === 0) {
        // No reviewer can run. Skip collecting and logging a model payload.
        entry.layer = plan.layer = 'model-disabled'
      } else if (decision.layer === 'hard-pass' && evidenceFlow && plan.evidence === undefined) {
        // No card can be issued. Avoid reading scripts and building a payload we cannot send.
        entry.layer = plan.layer = 'model-input'
        entry.proposed = 'retry'
        entry.modelInputProblem = '门卫无法核实操作的具体影响和目标'
      } else if (decision.layer === 'hard-pass') {
        const built = buildPayload({ tool: toolName, args: record.args, facts: decision.hard.facts, previousFailure: prior, host, workspaceRoot: session.workspaceRoot, os: osLabel, readText })
        if (!built.ok) {
          Object.assign(entry, { layer: 'model-input', proposed: 'ask', modelInputProblem: built.reason })
        } else {
          const injected = detectInjection(...built.texts)
          if (injected !== null) {
            entry.layer = 'hard-ask'
            plan.evidence = undefined
            entry.findings = [...entry.findings, { level: 'ask', rule: 'ask.injection', message: M['ask.injection'], evidence: injected }]
          } else {
            if (evidenceFlow) built.payload.host_evidence = {
              operation: plan.evidence.kind,
              target: plan.evidence.kind === 'git-push'
                ? '<CONFIGURED_GIT_REMOTE>'
                : sanitizerFor(host, session.workspaceRoot)(plan.evidence.target),
              locally_authorized: false,
            }
            Object.assign(entry, { layer: 'model', proposed: 'pending', sentToModel: built.payload })
            plan.review = { payload: built.payload, settings }
          }
        }
        plan.layer = entry.layer
        plan.action = plan.review !== null ? 'review' : 'ask'
      }
      plan.tracked = { id, workdir: decision.hard?.facts?.workdir, layer: entry.layer, fingerprint: decision.fingerprint, shadowHit: decision.allowlist?.status === 'hit', done: false }
      record.tracked = plan.tracked
    }
    entry.evaluateMs = now() - startedAt
    log.write('request', entry)
    return plan
  }

  /**
   * Answer or forward one approval request.
   * @param {any} req
   * @param {() => any} next
   * @returns {Promise<string>}
   */
  function onApproval(req, next) {
    const startedAt = now()
    const id = randomUUID()
    let plan = null
    let broken = false
    try {
      plan = evaluate(req, id, startedAt)
    } catch (error) {
      broken = true
      log.write('error', { where: 'approval', id, message: message(error) })
    }
    if (plan !== null && plan.mode === 'auto' && plan.action !== 'pass') {
      return plan.evidenceFlow ? actOnEvidence(plan, req, next) : act(plan, req, next)
    }
    // Observe mode: the review runs alongside the prompt and never delays it.
    if (plan?.review) reviewAlongside(plan, req.signal)
    return forward({ id, startedAt, tracked: plan?.tracked ?? null, quiet: plan === null && !broken }, next)
  }

  /**
   * Hand the request to the next answerer (the user) and log what came back.
   * @param {{ id: string, startedAt: number, tracked: Tracked | null, quiet: boolean, because?: string }} at
   * @param {() => any} next
   */
  function forward({ id, startedAt, tracked, quiet, because }, next) {
    const note = because !== undefined ? { because } : {}
    let forwarded
    try {
      forwarded = next()
    } catch (error) {
      if (!quiet) log.write('outcome', { id, decidedBy: 'user', ...note, error: message(error) })
      throw error
    }
    return Promise.resolve(forwarded).then(
      (outcome) => {
        if (!quiet) log.write('outcome', { id, decidedBy: 'user', ...note, outcome, waitedMs: now() - startedAt })
        if (tracked !== null) tracked.outcome = outcome
        return outcome
      },
      (error) => {
        if (!quiet) log.write('outcome', { id, decidedBy: 'user', ...note, error: message(error) })
        throw error
      },
    )
  }

  /**
   * Auto mode: decide on the hard rules and the model review, or hand the request to the user.
   * Whatever goes wrong on the way hands it to the user; nothing is ever allowed on an error.
   * @param {Plan} plan
   * @param {any} req
   * @param {() => any} next
   */
  async function act(plan, req, next) {
    let action = plan.action
    let because = plan.layer
    try {
      if (req.signal?.aborted) return settle(plan, 'cancelled', 'request-cancelled')
      if (action === 'review') {
        const result = await reviewNow(plan, req?.signal)
        // dsh has withdrawn the question (the call was stopped): its answer no longer matters.
        if (req?.signal?.aborted) return settle(plan, 'cancelled', 'request-cancelled')
        action = actionFor(result)
        because = action === 'allow-once' ? 'model-allow' : action === 'reject' ? 'model-deny' : 'model-ask'
      }
      if (action === 'allow-once') {
        // dsh freezes tool arguments, but the session can move to another
        // worktree or change permission while the asynchronous review runs.
        const live = sessionInfo(req.agent)
        const settings = getSettings()
        if (!plan.record || pendingCall(req) !== plan.record || plan.record.tracked !== plan.tracked ||
            sessionMode(mode(settings), live).effective !== 'auto' || !isDeepStrictEqual(live, plan.session) ||
            (plan.review && !isDeepStrictEqual(settings, plan.review.settings))) {
          return settle(plan, 'rejected', 'context-changed')
        }
        return settle(plan, 'allowed-once', because, snapshotFor(plan))
      }
      if (action === 'reject') return settle(plan, 'rejected', because)
    } catch (error) {
      log.write('error', { where: 'auto', id: plan.id, message: message(error) })
      because = 'error'
    }
    if (plan.unattended) return settle(plan, 'rejected', 'unattended')
    return forward({ id: plan.id, startedAt: plan.startedAt, tracked: plan.tracked, quiet: false, because }, next)
  }

  function evidenceFor(tool, record, session, facts) {
    return approvalEvidence({ tool, args: record?.args, session, facts, host, readText: readEvidenceText })
  }

  function adviseRetry(plan, req, because, reason) {
    if (req.signal?.aborted) return settle(plan, 'cancelled', 'request-cancelled')
    if (!plan.unattended) {
      try {
        notifyRetry?.(req.agent, reason)
      } catch (error) {
        log.write('error', { where: 'retry-notice', id: plan.id, message: message(error) })
      }
    }
    return settle(plan, 'rejected', because)
  }

  function evidenceStillMatches(plan, req) {
    if (now() - plan.startedAt > APPROVAL_LIFETIME_MS || getSettings().approvalFlow !== 'evidence') return false
    const session = sessionInfo(req.agent)
    const record = pendingCall(req)
    if (!record || record !== plan.record || record.tracked !== plan.tracked || req.toolName !== plan.toolName ||
        isUnattended(session) || sessionMode(mode(), session).effective !== 'auto') return false
    const decision = decide({ toolName: plan.toolName, reason: req.reason, record, session, host })
    if (decision.scope !== 'ok' || decision.layer === 'hard-deny' || decision.layer === 'contaminated' ||
        decision.hard?.findings.some(finding => UNVERIFIABLE_RULES.has(finding.rule))) return false
    const checked = evidenceFor(plan.toolName, record, session, decision.hard?.facts)
    return checked?.digest === plan.evidence?.digest
  }

  async function actOnEvidence(plan, req, next) {
    const retry = (code, reason) => adviseRetry(plan, req, code, reason)
    if (req.signal?.aborted) return settle(plan, 'cancelled', 'request-cancelled')
    if (plan.action === 'reject') return settle(plan, 'rejected', plan.layer)
    if (plan.unattended) return settle(plan, 'rejected', 'unattended')
    if (plan.evidence === undefined || plan.layer === 'model-input' || plan.layer === 'contaminated') {
      return retry('evidence-missing', missingEvidenceMessage(plan))
    }
    if (plan.action === 'review') {
      const verdict = await reviewNow(plan, req.signal)
      if (req.signal?.aborted) return settle(plan, 'cancelled', 'request-cancelled')
      if (actionFor(verdict) === 'reject') return settle(plan, 'rejected', 'model-deny')
      if (actionFor(verdict) === 'retry') return retry('model-retry', '复核仍无法确认这条提权的影响。')
    }

    // The native question owns the one-shot authorization. The model can veto
    // or request more evidence; it cannot grant access through this flow.
    const original = Object.getOwnPropertyDescriptor(req, 'displayReason')
    try {
      if (!evidenceStillMatches(plan, req)) return retry('evidence-changed', '审批准备期间，执行参数、目标或会话权限发生了变化。')
      Object.defineProperty(req, 'displayReason', {
        configurable: true, enumerable: true, value: cardDisplay(plan.evidence),
      })
    } catch {
      return retry('approval-card-unavailable', '当前审批客户端无法接收可核实的操作说明。')
    }
    try {
      const outcome = await next()
      if (req.signal?.aborted) return settle(plan, 'cancelled', 'request-cancelled')
      if (outcome === 'allowed-once' && !evidenceStillMatches(plan, req)) {
        return retry('evidence-changed', '审批已过期，或执行参数、目标、会话权限发生了变化。')
      } else if (outcome === 'rejected') {
        try {
          notifyRetry?.(req.agent, '用户退回本次提权。请说明更小的操作，或在沙箱内改写后重试。')
        } catch (error) {
          log.write('error', { where: 'retry-notice', id: plan.id, message: message(error) })
        }
      }
      return forward({ id: plan.id, startedAt: plan.startedAt, tracked: plan.tracked, quiet: false, because: 'evidence-card' }, () => outcome)
    } catch (error) {
      log.write('error', { where: 'evidence-approval', id: plan.id, message: message(error) })
      return retry('approval-card-error', '本次审批或执行前核验失败。')
    } finally {
      if (original === undefined) delete req.displayReason
      else Object.defineProperty(req, 'displayReason', original)
    }
  }

  /**
   * Record the plugin's own answer.
   * @param {Plan} plan
   * @param {'allowed-once' | 'rejected' | 'cancelled'} outcome
   * @param {string} because - the layer or reason behind it.
   * @param {object} [snapshot]
   */
  function settle(plan, outcome, because, snapshot) {
    log.write('outcome', { id: plan.id, decidedBy: 'doorman', outcome, because, ...(snapshot !== undefined ? { snapshot } : {}), waitedMs: now() - plan.startedAt })
    if (plan.tracked !== null) plan.tracked.outcome = outcome
    return outcome
  }

  /**
   * Snapshot what an auto-allowed call is known to change, before it runs. Throws when the
   * snapshot cannot be written: the call then goes to the user instead.
   * @param {Plan} plan
   * @returns {object | undefined} what was kept, for the outcome line.
   */
  function snapshotFor(plan) {
    if (snapshots === undefined) return undefined
    const { toolName, decision, session, record } = plan
    const taken = capture({ tool: toolName, facts: decision.hard?.facts, host, workspaceRoot: session?.workspaceRoot })
    if (taken.files.length === 0 && taken.dirs.length === 0) return taken.skipped.length > 0 ? { skipped: taken.skipped } : undefined
    const shell = toolName === 'pwsh' || toolName === 'bash'
    const saved = snapshots.save({
      id: plan.id,
      at: new Date(now()).toISOString(),
      tool: toolName,
      sessionId: session?.sessionId,
      workspaceRoot: session?.workspaceRoot,
      ...(shell ? { command: record?.args?.command } : { filePath: record?.args?.file_path }),
      files: taken.files,
      dirs: taken.dirs,
      skipped: taken.skipped,
    })
    if (plan.tracked !== null && taken.dirs.length > 0) plan.tracked.listing = taken.dirs
    return {
      file: path.basename(saved.file),
      files: taken.files.length,
      notDiffable: taken.files.filter(f => !f.diffable).map(f => ({ path: f.path, reason: f.reason })),
      dirs: taken.dirs.length,
      entries: taken.dirs.reduce((n, d) => n + d.entries.length, 0),
      ...(taken.skipped.length > 0 ? { skipped: taken.skipped } : {}),
    }
  }

  /**
   * Run and record a review. Only auto mode waits for its result.
   * @param {Plan} plan
   * @param {AbortSignal | undefined} signal
   */
  async function reviewNow(plan, signal) {
    const { payload, settings } = /** @type {NonNullable<Plan['review']>} */ (plan.review)
    let result
    try {
      result = await reviewImpl({ payload, settings, getKey, limiter, fetchImpl, signal })
      log.write('model', { id: plan.id, ...summarizeReview(result), proposed: proposedAction(plan, result) })
    } catch (error) {
      result = { status: 'error', kind: 'internal' }
      log.write('model', { id: plan.id, status: 'error', kind: 'internal', message: message(error), proposed: 'ask' })
    }
    if (plan.tracked !== null) {
      plan.tracked.verdict = result
      postCheck(plan.tracked)
    }
    return result
  }

  /**
   * Observe mode's review: it runs alongside the prompt, and its verdict is only logged.
   * @param {Plan} plan
   * @param {AbortSignal | undefined} signal
   */
  function reviewAlongside(plan, signal) {
    Promise.resolve()
      .then(() => reviewNow(plan, signal))
      .catch(error => log.write('error', { where: 'model', id: plan.id, message: message(error) }))
  }

  /**
   * The deterministic post-check of a finished escalated call, and what the allowlist learns from it
   * (design §2 事后检查 and §5; the model's look at the output comes in a later stage). A listed command
   * that misbehaved — or was turned down — is blocked ("以后都弹给我"); an eligible command the model
   * allowed at low risk that finished cleanly is added. It runs once the result and, for a reviewed
   * call, the verdict are both in, whichever comes last.
   * @param {Tracked} tracked
   */
  function postCheck(tracked) {
    if (allowlist === undefined || tracked.done || tracked.fingerprint === undefined) return
    try {
      const fp = tracked.fingerprint
      if (tracked.layer === 'allowlist-hit' || tracked.shadowHit) {
        if (tracked.summary === undefined) return
        tracked.done = true
        const problems = postCheckProblems(tracked)
        if (problems.length === 0) {
          allowlist.touch(fp)
          return
        }
        const entry = allowlist.block(fp, problems)
        log.write(would('remove'), { id: tracked.id, commandKey: fp.key.slice(0, 16), entryId: entry?.id, block: true, problems })
        return
      }
      if (tracked.layer !== 'model' || !fp.eligible) return
      if (tracked.summary === undefined || tracked.verdict === undefined) return
      tracked.done = true
      const verdict = tracked.verdict
      if (verdict.status !== 'ok' || verdict.decision !== 'allow' || verdict.risk !== 'low') return
      if (postCheckProblems(tracked).length > 0) return
      // A repeat would overwrite what this run created outside the workspace.
      if (fp.outsideWrites.some(p => host.exists(p))) return
      const entry = allowlist.add(fp, { explanation: verdict.explanation, model: verdict.model })
      if (entry !== null) {
        log.write(would('add'), { id: tracked.id, commandKey: fp.key.slice(0, 16), entryId: entry.id, dependsOn: entry.dependsOn, explanation: verdict.explanation, model: verdict.model })
      }
    } catch (error) {
      log.write('error', { where: 'allowlist', id: tracked.id, message: message(error) })
    }
  }

  /**
   * Check the model connection with a fixed, harmless request.
   * @param {string} trigger - why the check runs (startup, key-changed, settings-changed).
   */
  async function selfTest(trigger) {
    const settings = getSettings()
    let result
    try {
      result = await reviewImpl({ payload: selfTestPayload(osLabel), settings, getKey, limiter, fetchImpl })
    } catch (error) {
      result = { status: 'error', kind: 'internal', message: message(error) }
    }
    log.write('model-selftest', { trigger, model: settings.model, baseUrl: settings.baseUrl, ...summarizeReview(result) })
    return result
  }

  return { onPreExecute, onResult, onApproval, selfTest, mode }
}

function proposedAction(plan, result) {
  const action = actionFor(result)
  return plan.evidenceFlow && action === 'allow-once' ? 'ask' : action
}

function missingEvidenceMessage(plan) {
  const invocations = plan.decision.hard?.facts?.invocations ?? []
  if (invocations.some(call => call.name === 'git' && call.args[0] === 'push')) {
    return '门卫无法绑定这次推送。先在沙箱内完成暂存和提交，再单独申请一次推送，写明已配置的远端和目标分支。'
  }
  if (plan.toolName === 'write' || plan.toolName === 'edit') {
    return '门卫无法核实文件目标或现有内容。请指定一个已存在目录下的明确文件路径，优先写入工作区。'
  }
  return '门卫无法核实要运行的程序或脚本、操作目标或实际影响。请给出明确路径，并把脚本和临时输出放在工作区。'
}

/**
 * The allowlist part of a request log line: the command's evidence hash (the identity key, shortened;
 * the command itself is already on the line), whether it may be listed and why not, the files it is
 * bound to, and what the lookup found.
 */
function describeAllowlist({ fingerprint: fp, allowlist: found }) {
  if (fp === undefined) return found === undefined ? {} : { allowlist: { lookup: found.status, message: found.message } }
  return {
    ...(typeof fp.key === 'string' ? { commandKey: fp.key.slice(0, 16) } : {}),
    allowlist: {
      lookup: found?.status,
      ...(found?.entry !== undefined ? { entryId: found.entry.id } : {}),
      ...(found?.message !== undefined ? { message: found.message } : {}),
      eligible: fp.eligible,
      ...(fp.reasons.length > 0 ? { reasons: fp.reasons } : {}),
      dependsOn: fp.dependsOn,
    },
  }
}

/** Keep facts readable in logs. */
function compactFacts(facts) {
  if (facts === undefined || facts === null) return undefined
  const cap = (list, n = 20) => (Array.isArray(list) ? list.slice(0, n) : undefined)
  return {
    workdir: facts.workdir,
    target: facts.target,
    exists: facts.exists,
    outside: facts.outside,
    opaque: facts.opaque,
    inlineCode: facts.inlineCode,
    deletes: cap(facts.deletes),
    writes: cap(facts.writes),
    moves: cap(facts.moves),
    runs: cap(facts.runs),
    unknownRuns: cap(facts.unknownRuns, 10),
    downloads: facts.downloads,
    packageScripts: facts.packageScripts,
    outsidePaths: cap(facts.outsidePaths),
    commands: cap(facts.commands, 40),
    sessionChanges: cap(facts.sessionChanges, 10),
    parseIssues: cap(facts.parseIssues, 10),
  }
}
