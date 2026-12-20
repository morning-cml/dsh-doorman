import { AUTO_PRESET } from './settings.js'

function statusLabel(mode, flow) {
  if (mode.effective === 'auto') {
    return {
      name: '🟢 门卫自动审批',
      description: flow === 'legacy'
        ? '门卫可批准或拒绝提权，无法判断时由你决定。'
        : '门卫先核对提权目标和影响。通过审查后，仍需你批准这一次。',
    }
  }
  return {
    name: '🟡 门卫仅观察',
    description: (mode.note ? mode.note + '。' : '') + '门卫只记录审查结果，提权由 dsh 原生审批。',
  }
}

/**
 * The profile owns the red fallback even when dsh skips the entire bundle.
 * In dsh 0.3, resolve() returns a validated in-memory spec shared by both
 * catalog lists. Only borrow its display fields while the hooks are mounted.
 */
export function showPresetStatus(ctx, mode, flow, log) {
  if (mode.effective === 'off' || typeof ctx.inject !== 'function') return
  const label = statusLabel(mode, flow)
  const report = error => log.write('error', { where: 'preset-status', message: String(error) })
  try {
    ctx.inject(['permissionPresets', 'sandboxPolicy'], scope => {
      const refresh = () => {
        try { scope.emit('permission-presets/catalog-changed') } catch (error) { report(error) }
      }
      try {
        const presets = scope.get('permissionPresets')
        if (!presets?.names?.includes(AUTO_PRESET) || typeof presets.resolve !== 'function') return
        const spec = presets.resolve(AUTO_PRESET)
        if (spec.sandbox !== 'workspace-write' || spec.approval !== 'ask') return
        scope.effect(() => {
          const previous = { ...spec }
          const restore = () => {
            for (const key of ['name', 'description']) {
              if (spec[key] !== label[key]) continue
              if (Object.hasOwn(previous, key)) spec[key] = previous[key]
              else delete spec[key]
            }
            refresh()
          }
          try {
            Object.assign(spec, label)
          } catch (error) {
            restore()
            throw error
          }
          refresh()
          return restore
        }, 'dsh-doorman: permission preset status')
      } catch (error) {
        report(error)
      }
    })
  } catch (error) {
    report(error)
  }
}
