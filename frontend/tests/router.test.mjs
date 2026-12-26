import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const here = path.dirname(fileURLToPath(import.meta.url))
const routerSource = readFileSync(path.resolve(here, '../src/router/index.js'), 'utf8')

/** 只截取 routes 定义区间，避免 beforeEach 中的 next({ path: '/login' }) 干扰 */
function routesSection() {
  const start = routerSource.indexOf('const routes = [')
  const end = routerSource.indexOf('const router = createRouter')
  assert.ok(start >= 0 && end > start, '未能定位 routes 定义区间')
  return routerSource.slice(start, end)
}

function extractAll(regex) {
  const out = []
  const section = routesSection()
  let m
  while ((m = regex.exec(section)) !== null) out.push(m[1])
  return out
}

test('路由 path 不重复（BUG-12：saved-searches 仅定义一次）', () => {
  const paths = extractAll(/\bpath:\s*['"]([^'"]+)['"]/g)
  assert.ok(paths.length > 20, `应解析到路由列表，实际 ${paths.length}`)
  const seen = new Map()
  const dup = []
  for (const p of paths) {
    if (seen.has(p)) dup.push(p)
    seen.set(p, true)
  }
  assert.deepEqual(dup, [], `存在重复 path: ${dup.join(', ')}`)
  assert.equal(paths.filter(p => p === 'saved-searches').length, 1)
})

test('路由 name 不重复', () => {
  const names = extractAll(/\bname:\s*['"]([^'"]+)['"]/g)
  assert.ok(names.length > 20, `应解析到路由 name，实际 ${names.length}`)
  const seen = new Set()
  const dup = []
  for (const n of names) {
    if (seen.has(n)) dup.push(n)
    seen.add(n)
  }
  assert.deepEqual(dup, [], `存在重复 name: ${dup.join(', ')}`)
  assert.equal(names.filter(n => n === 'SavedSearch').length, 1)
})
