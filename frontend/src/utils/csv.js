/**
 * CSV 导出公共工具（SEC-07：CSV 公式注入防护 + 统一导出入口）
 *
 * 纯函数（csvCell / toCsvCell / toCsv）不依赖任何浏览器全局对象，可在 Node 中直接导入测试；
 * 浏览器下载（downloadCsv / downloadBlob）只在函数被调用时才访问 document / Blob / URL。
 */

/** 单元格最大长度（Excel 单元格字符上限） */
export const MAX_CELL_LENGTH = 32767

/** 公式注入触发前缀：= + - @ 以及 Tab / CR（含换行，防止换行后拼接公式） */
const FORMULA_PREFIX_RE = /^[=+\-@\t\r\n]/

/** 将换行统一为 LF，避免 CRLF/CR 造成 CSV 结构混乱 */
function normalizeNewlines(text) {
  return text.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
}

/**
 * 生成单个 CSV 单元格（始终使用双引号包裹）。
 * - 以 = + - @ Tab CR 开头的值前置单引号 `'` 中和公式注入
 * - 双引号转义为 ""
 * - 换行规范为 \n
 * - 内容长度上限 32767（超出截断，含前置单引号）
 */
export function csvCell(value) {
  if (value === null || value === undefined) return '""'
  let text = typeof value === 'string' ? value : String(value)
  const needsPrefix = FORMULA_PREFIX_RE.test(text)
  text = normalizeNewlines(text)
  if (needsPrefix) text = "'" + text
  if (text.length > MAX_CELL_LENGTH) text = text.slice(0, MAX_CELL_LENGTH)
  return '"' + text.replace(/"/g, '""') + '"'
}

/** 别名：便于调用方语义化使用 */
export const toCsvCell = csvCell

/** 将一组行序列化为 CSV 文本（可选 BOM、表头、对象列定义） */
export function toCsv(rows, options = {}) {
  const { columns, headers, bom = true, newline = '\r\n' } = options
  const list = Array.isArray(rows) ? rows : []
  const lines = []

  if (Array.isArray(columns) && columns.length) {
    const cols = columns.map(c => (typeof c === 'string' ? { key: c, label: c } : c))
    lines.push(cols.map(c => csvCell(c.label ?? c.key)).join(','))
    for (const row of list) {
      lines.push(cols.map(c => csvCell(row?.[c.key])).join(','))
    }
  } else {
    if (Array.isArray(headers) && headers.length) {
      lines.push(headers.map(csvCell).join(','))
    }
    for (const row of list) {
      if (Array.isArray(row)) {
        lines.push(row.map(csvCell).join(','))
      } else if (row && typeof row === 'object') {
        lines.push(Object.values(row).map(csvCell).join(','))
      } else {
        lines.push(csvCell(row))
      }
    }
  }

  const body = lines.join(newline)
  return (bom ? '\uFEFF' : '') + body
}

/** 触发浏览器下载（仅浏览器环境可用） */
export function downloadBlob(data, filename = 'download.bin', mime = 'application/octet-stream') {
  if (typeof document === 'undefined' || typeof URL === 'undefined' || typeof Blob === 'undefined') {
    throw new Error('downloadBlob 仅支持浏览器环境')
  }
  const blob = data instanceof Blob ? data : new Blob([data], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

/**
 * 导出 CSV 文件。
 * @param {Array|string} rowsOrText 行数组（二维数组或对象数组）或已生成的 CSV 文本
 * @param {string} filename 文件名
 * @param {object} options toCsv 选项（columns/headers/bom/newline）
 */
export function downloadCsv(rowsOrText, filename = 'export.csv', options = {}) {
  const text = typeof rowsOrText === 'string' ? rowsOrText : toCsv(rowsOrText, options)
  downloadBlob(text, filename, 'text/csv;charset=utf-8')
}
