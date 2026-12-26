/**
 * 前端质量门禁（零新增依赖）：
 * 1. 路由 path / name 唯一性
 * 2. Vue <script setup> 与 JS 文件语法检查（使用 vite 已内置的 esbuild）
 * 3. 禁止直接 v-html / innerHTML 注入
 * 4. 必备安全/质量模块存在性（CSV 工具导出）
 * 用法：node scripts/lint.mjs
 */
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import path from 'node:path'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const srcDir = path.join(root, 'src')
const errors = []
const warnings = []
let checkedFiles = 0

function fail(file, msg) {
  errors.push(`${path.relative(root, file)}: ${msg}`)
}

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name)
    const st = statSync(full)
    if (st.isDirectory()) walk(full, out)
    else out.push(full)
  }
  return out
}

// ---------- 1. 路由唯一性 ----------
function checkRoutes() {
  const file = path.join(srcDir, 'router', 'index.js')
  if (!existsSync(file)) { fail(file, '路由文件不存在'); return }
  const source = readFileSync(file, 'utf8')
  const start = source.indexOf('const routes = [')
  const end = source.indexOf('const router = createRouter')
  if (start < 0 || end <= start) { fail(file, '无法定位 routes 定义区间'); return }
  const section = source.slice(start, end)
  const paths = [...section.matchAll(/\bpath:\s*['"]([^'"]+)['"]/g)].map(m => m[1])
  const names = [...section.matchAll(/\bname:\s*['"]([^'"]+)['"]/g)].map(m => m[1])
  for (const [label, list] of [['path', paths], ['name', names]]) {
    const seen = new Set()
    for (const v of list) {
      if (seen.has(v)) fail(file, `路由 ${label} 重复: ${v}`)
      seen.add(v)
    }
  }
}

// ---------- 2. 语法检查（esbuild） ----------
async function loadEsbuild() {
  try {
    return await import('esbuild')
  } catch (e) {
    warnings.push('未找到 esbuild，跳过语法解析检查')
    return null
  }
}

async function checkSyntax(esbuild) {
  if (!esbuild) return
  const files = walk(srcDir).filter(f => f.endsWith('.js') || f.endsWith('.vue'))
  for (const file of files) {
    const source = readFileSync(file, 'utf8')
    checkedFiles += 1
    try {
      if (file.endsWith('.js')) {
        await esbuild.transform(source, { loader: 'js', format: 'esm' })
      } else {
        const match = source.match(/<script\b[^>]*>([\s\S]*?)<\/script>/)
        if (match) {
          await esbuild.transform(match[1], { loader: 'js', format: 'esm' })
        }
      }
    } catch (e) {
      const detail = (e.errors && e.errors[0] && e.errors[0].text) || e.message
      fail(file, `语法错误: ${detail}`)
    }
  }
}

// ---------- 3. 危险 DOM 注入 ----------
function checkDangerousHtml() {
  const files = walk(srcDir).filter(f => f.endsWith('.vue') || f.endsWith('.js'))
  for (const file of files) {
    const source = readFileSync(file, 'utf8')
    if (/\bv-html\s*=/.test(source)) fail(file, '禁止使用 v-html（XSS 风险）')
    if (/\.innerHTML\s*=/.test(source) || /\.outerHTML\s*=/.test(source)) {
      fail(file, '禁止直接赋值 innerHTML/outerHTML（XSS 风险）')
    }
    if (/\bdocument\.write\s*\(/.test(source)) fail(file, '禁止使用 document.write')
  }
}

// ---------- 4. 必备模块 ----------
async function checkRequiredModules() {
  const csvFile = path.join(srcDir, 'utils', 'csv.js')
  if (!existsSync(csvFile)) { fail(csvFile, 'CSV 公共工具缺失'); return }
  try {
    const mod = await import(pathToFileURL(csvFile).href)
    for (const fn of ['csvCell', 'toCsvCell', 'toCsv', 'downloadCsv', 'downloadBlob']) {
      if (typeof mod[fn] !== 'function') fail(csvFile, `缺少导出函数 ${fn}`)
    }
  } catch (e) {
    fail(csvFile, `无法导入 CSV 工具: ${e.message}`)
  }
}

// ---------- 5. 业务页面禁止绕过公共工具手写 Blob 下载（应复用 utils/csv.js） ----------
function checkRawCsvDownload() {
  const viewsDir = path.join(srcDir, 'views')
  if (!existsSync(viewsDir)) return
  for (const file of walk(viewsDir).filter(f => f.endsWith('.vue'))) {
    const source = readFileSync(file, 'utf8')
    if (/new\s+Blob\s*\(/.test(source) || /URL\.createObjectURL\s*\(/.test(source)) {
      fail(file, '请使用 utils/csv.js 的 downloadCsv/downloadBlob 完成文件导出')
    }
  }
}

const esbuild = await loadEsbuild()
checkRoutes()
await checkSyntax(esbuild)
checkDangerousHtml()
await checkRequiredModules()
checkRawCsvDownload()

for (const w of warnings) console.warn(`[lint][warn] ${w}`)
if (errors.length) {
  console.error(`[lint] 发现 ${errors.length} 个问题：`)
  for (const e of errors) console.error(`  - ${e}`)
  process.exit(1)
}
console.log(`[lint] 通过：检查 ${checkedFiles} 个源码文件，路由唯一性/语法/危险注入/CSV 工具均正常`)
