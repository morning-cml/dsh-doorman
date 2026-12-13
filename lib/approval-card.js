import { createHash } from 'node:crypto'
import { redactSecrets } from './model/redact.js'
import { clip } from './text.js'

export const CARD_FIELD = 'x-doorman-review'

// Git approval covers an ordinary push with one destination. Other forms can
// affect several refs or derive their target from configuration we cannot bind.
function gitPush(args, facts, host, readText) {
  const command = /^\s*git[ \t]+push(?:[ \t]+([\w-]+)(?:[ \t]+((?:HEAD:refs\/heads\/)?[\w][\w./-]*))?)?\s*$/i.exec(args?.command ?? '')
  if (command === null || facts?.invocations?.length !== 1 || !facts.workdir) return undefined
  const { P } = host.tools
  const gitDir = P.join(facts.workdir, '.git')
  if (host.tools.key(host.tools.real(gitDir)) !== host.tools.key(gitDir)) return undefined
  const config = readText(P.join(gitDir, 'config'))
  const head = readText(P.join(gitDir, 'HEAD'))
  if (typeof config !== 'string' || config.length > 65536 || typeof head !== 'string') return undefined
  const current = /^ref: refs\/heads\/([\w][\w./-]*)\s*$/.exec(head)?.[1]
  if (!current) return undefined

  const entries = new Map()
  let section = ''
  for (const raw of config.split(/\r?\n/)) {
    const line = raw.trim()
    if (line === '' || /^[#;]/.test(line)) continue
    const heading = /^\[([a-z]+)(?: "([\w./-]+)")?\]$/i.exec(line)
    if (heading !== null) {
      section = [heading[1].toLowerCase(), heading[2]].filter(Boolean).join('.')
      if (/^(?:include|includeif|url|extensions)(?:\.|$)/.test(section)) return undefined
      continue
    }
    const kv = /^([a-z][\w-]*)\s*=\s*([^\r\n]+)$/i.exec(line)
    if (kv === null || /["\\#;]/.test(kv[2]) || section === '') return undefined
    const key = section + '.' + kv[1].toLowerCase()
    if (entries.has(key)) return undefined
    entries.set(key, kv[2].trim())
  }

  const pushDefault = entries.get('push.default')
  if (pushDefault !== undefined && pushDefault !== 'simple') return undefined
  if (entries.has('core.hookspath') || entries.get('push.followtags') === 'true') return undefined
  const branch = command[2]?.replace(/^HEAD:refs\/heads\//, '') ?? current
  if (!validBranch(branch) || !validBranch(current)) return undefined
  const remote = command[1] ?? entries.get('branch.' + current + '.pushremote') ??
    entries.get('remote.pushdefault') ?? entries.get('branch.' + current + '.remote')
  if (!remote || !/^[\w-]+$/.test(remote)) return undefined
  if (command[2] === undefined && entries.get('branch.' + current + '.merge') !== 'refs/heads/' + current) return undefined
  if (entries.has('remote.' + remote + '.push') || entries.has('remote.' + remote + '.mirror')) return undefined
  const address = entries.get('remote.' + remote + '.pushurl') ?? entries.get('remote.' + remote + '.url')
  const destination = /^https:\/\/([\w.-]+(?::\d+)?)\/([\w./-]+)$/.exec(address ?? '')
  if (destination === null || destination[2].split('/').some(part => part === '.' || part === '..' || part === '')) return undefined
  const source = command[2]?.startsWith('HEAD:') || command[2] === undefined ? current : branch
  const ref = 'refs/heads/' + source
  const loose = readText(P.join(gitDir, ref))
  const packed = loose === undefined ? readText(P.join(gitDir, 'packed-refs')) : undefined
  const commit = loose?.trim() ?? packed?.split(/\r?\n/).find(line => line.endsWith(' ' + ref))?.split(' ')[0]
  if (!/^[\da-f]{40}(?:[\da-f]{24})?$/i.test(commit ?? '')) return undefined

  const repository = destination[1] + '/' + destination[2].replace(/\.git$/, '')
  return {
    kind: 'git-push',
    binding: { config, head, commit, remote, branch },
    title: { zh: '推送 Git 提交', en: 'Push Git commits' },
    target: repository + ' · ' + remote + '/' + branch,
    effect: {
      zh: '把提交 ' + commit.slice(0, 12) + ' 推到仓库配置中的目标分支。Git 会联网，并可能使用本机凭据或运行推送钩子。',
      en: 'Push commit ' + commit.slice(0, 12) + ' to the branch in this repository’s configuration. Git will use the network and may use local credentials or run push hooks.',
    },
  }
}

function validBranch(branch) {
  return /^[\w][\w./-]*$/.test(branch) && !branch.includes('..') && !branch.includes('//') &&
    !branch.split('/').some(part => part.startsWith('.') || part.endsWith('.lock')) &&
    !/[./]$/.test(branch)
}

function fileChange(tool, args, facts, host, readText) {
  if (typeof facts?.target !== 'string' || typeof facts.realTarget !== 'string' || typeof facts.exists !== 'boolean') return undefined
  if (tool === 'edit' && !facts.exists) return undefined
  if (!host.isDirectory(host.tools.P.dirname(facts.realTarget))) return undefined
  const current = facts.exists ? readText(facts.realTarget) : null
  if (current === undefined) return undefined
  const labels = tool === 'edit'
    ? { zh: '编辑文件', en: 'Edit a file' }
    : facts.exists ? { zh: '覆盖已有文件', en: 'Replace an existing file' } : { zh: '创建文件', en: 'Create a file' }
  return {
    kind: tool,
    binding: { target: facts.target, realTarget: facts.realTarget, exists: facts.exists, current },
    title: labels,
    target: facts.realTarget,
    effect: tool === 'edit'
      ? { zh: args.replace_all ? '替换文件中所有匹配的文本。' : '替换文件中指定的一段文本。', en: args.replace_all ? 'Replace every matching text fragment in the file.' : 'Replace the specified text fragment in the file.' }
      : facts.exists ? { zh: '现有内容会被替换。', en: 'The current contents will be replaced.' }
        : { zh: '在此路径写入一个新文件。', en: 'Write a new file at this path.' },
  }
}

/** Build a native approval only when the Host can describe a concrete target. */
export function approvalEvidence({ tool, args, session, facts, host, readText }) {
  if (!args || !session?.sessionId || !session.workspaceRoot) return undefined
  const isFile = tool === 'write' || tool === 'edit'
  const evidence = isFile ? fileChange(tool, args, facts, host, readText) : gitPush(args, facts, host, readText)
  if (evidence === undefined) return undefined
  const { binding, ...description } = evidence
  return {
    ...description,
    digest: createHash('sha256').update(JSON.stringify({
      tool, args, binding,
      sessionId: session.sessionId, workspace: session.workspaceRoot, cwd: session.cwd,
      sandbox: session.sandboxMode, preset: session.preset, roots: session.extraWritableRoots,
    })).digest('hex'),
    original: isFile ? undefined : redactSecrets(clip(args.command, 4000)),
    target: redactSecrets(evidence.target),
  }
}

export function cardDisplay(evidence) {
  const why = {
    zh: 'DSH 请求这一次在工作区沙箱外执行。',
    en: 'DSH requested to run this operation once outside the workspace sandbox.',
  }
  const plain = lang => evidence.title[lang] + ' · ' + evidence.target + '\n' + evidence.effect[lang] + ' ' + why[lang]
  return {
    en: plain('en'),
    zh: plain('zh'),
    [CARD_FIELD]: JSON.stringify({
      title: evidence.title, effect: evidence.effect, target: evidence.target, why, original: evidence.original,
    }),
  }
}
