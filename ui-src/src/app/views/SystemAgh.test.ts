import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import SystemAgh from './SystemAgh.vue'

type Call = { method: string; url: string; body?: Record<string, unknown> }

function stubApi(status: Record<string, unknown>, extra: Record<string, unknown> = {}) {
  const calls: Call[] = []
  const f = vi.fn(async (url: string, init?: { method?: string; body?: string }) => {
    const method = init?.method || 'GET'
    const body = init?.body ? JSON.parse(init.body) as Record<string, unknown> : undefined
    calls.push({ method, url, body })
    const key = Object.keys(extra).find(k => url.endsWith(k))
    const payload = key ? extra[key] : url.endsWith('/agh/status') ? status : url.endsWith('/agh/releases') ? { tag: 'latest', asset: null } : {}
    return new Response(JSON.stringify(payload), { status: 200 })
  })
  vi.stubGlobal('fetch', f)
  return calls
}

const props = { busyId: '', runInstall: vi.fn(async () => {}) }
const base = { enabled: false, url: 'http://127.0.0.1:8097', aghUrl: '', managed: true }

describe('SystemAgh (модульная схема)', () => {
  beforeEach(() => { vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] }) })
  afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals() })

  it('не установлен: нет ошибки «демон не отвечает», настройки доступны до установки', async () => {
    stubApi({ ...base, installed: false, lastError: 'демон не отвечает' })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    expect(w.text()).toContain('не установлен')
    expect(w.text()).not.toContain('демон не отвечает')
    expect(w.text()).toContain('Адрес и пароль можно ввести и проверить до установки')
    expect(w.find('input[placeholder="http://192.168.1.2:3000"]').exists()).toBe(true)
    // заглушка адреса не подставляется в поле
    expect((w.find('input[placeholder="http://192.168.1.2:3000"]').element as HTMLInputElement).value).toBe('')
  })

  it('установка без адреса AdGuard Home не стартует', async () => {
    stubApi({ ...base, installed: false })
    const run = vi.fn(async () => {})
    const w = mount(SystemAgh, { props: { busyId: '', runInstall: run } })
    await flushPromises()
    await w.findAll('button').find(b => b.text() === 'Установить')!.trigger('click')
    await flushPromises()
    expect(run).not.toHaveBeenCalled()
  })

  it('показывает подключение из счётчиков коллектора и пропущенные записи', async () => {
    stubApi({
      ...base, installed: true, healthy: true, enabled: true, aghUrl: 'http://192.168.1.2:3000', version: 'abc', aghConnection: 'connected',
      learned: { total: 7, groups: { a: 4, b: 3 } },
      stats: { poll_attempts: 10, poll_ok: 9, poll_entries: 500, a_questions: 300, a_answers: 280, accepted_observations: 200,
        skipped_blocked: 5, skipped_reserved: 3, skipped_stale: 2, table: { names: 120, addresses: 150, memory: 2048 } },
    })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    const t = w.text()
    expect(t).toContain('AdGuard Home: Подключен')
    expect(t).toContain('имён: 120 · адресов: 150')
    expect(t).toContain('9/10 успешно')
    expect(t).toContain('пропущено (блокировки AGH, служебные и LAN-адреса, устаревшие): 10')
    expect(t).toContain('в группы: 7 (2 шт.)')
  })

  it('старый коллектор помечается, ошибка опроса видна', async () => {
    stubApi({
      ...base, installed: true, healthy: true, enabled: true, aghUrl: 'http://192.168.1.2:3000', outdated: true,
      aghConnection: 'error', aghConnectionError: 'AdGuard Home отклонил логин/пароль',
      stats: { poll_attempts: 3, poll_ok: 0, poll_error: 'AdGuard Home rejected the login/password (HTTP 401)' },
    })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    expect(w.text()).toContain('старая версия коллектора')
    expect(w.text()).toContain('AdGuard Home: Ошибка')
  })

  it('галка отправляет сохранённый адрес и не трогает пароль', async () => {
    const calls = stubApi({ ...base, installed: true, healthy: true, aghUrl: 'http://192.168.1.2:3000', authUsername: 'admin', authConfigured: true })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    await w.find('input[type="checkbox"]').setValue(true)
    await flushPromises()
    const post = calls.find(c => c.method === 'POST' && c.url.endsWith('/agh/settings'))
    expect(post?.body).toMatchObject({ enabled: true, aghUrl: 'http://192.168.1.2:3000', username: 'admin', password: null })
  })

  it('проверка соединения берёт значения формы, в том числе несохранённый пароль', async () => {
    const calls = stubApi(
      { ...base, installed: false, aghUrl: 'http://192.168.1.2:3000', authUsername: 'admin' },
      { '/agh/check': { connection: 'error', error: 'Неверные логин/пароль AdGuard Home (HTTP 401)' } },
    )
    const w = mount(SystemAgh, { props })
    await flushPromises()
    await w.find('input[type="password"]').setValue('new-secret')
    await w.findAll('button').find(b => b.text().includes('Проверить соединение'))!.trigger('click')
    await flushPromises()
    const post = calls.find(c => c.url.endsWith('/agh/check'))
    expect(post?.body).toMatchObject({ aghUrl: 'http://192.168.1.2:3000', username: 'admin', password: 'new-secret' })
    expect(w.text()).toContain('проверка: ошибка')
    expect(w.text()).toContain('Неверные логин/пароль')
  })

  it('фоновое обновление статуса не затирает вводимый адрес', async () => {
    stubApi({ ...base, installed: true, healthy: true, aghUrl: 'http://192.168.1.2:3000' })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    const input = w.find('input[placeholder="http://192.168.1.2:3000"]')
    await input.setValue('http://10.0.0.5:3000')
    vi.advanceTimersByTime(16000)
    await flushPromises()
    expect((input.element as HTMLInputElement).value).toBe('http://10.0.0.5:3000')
  })
})
