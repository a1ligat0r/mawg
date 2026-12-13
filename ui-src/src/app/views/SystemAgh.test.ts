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
    const payload = key ? extra[key] : url.endsWith('/agh/status') ? status : {}
    return new Response(JSON.stringify(payload), { status: 200 })
  })
  vi.stubGlobal('fetch', f)
  return calls
}

describe('SystemAgh', () => {
  beforeEach(() => { vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] }) })
  afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals() })

  it('показывает состояние опроса и статистику, без кнопок установки', async () => {
    stubApi({
      enabled: true, url: 'http://192.168.1.2:3000', authConfigured: true, authUsername: 'admin', healthy: true, lastOk: '12s',
      learned: { total: 7, groups: { a: 4, b: 3, c: 0 } },
      stats: { pollAttempts: 10, pollOk: 9, entries: 500, aQuestions: 300, aAnswers: 280, skippedBlocked: 5, skippedReserved: 3, skippedStale: 2, names: 120, addresses: 150 },
    })
    const w = mount(SystemAgh)
    await flushPromises()
    const text = w.text()
    expect(text).toContain('опрос идёт')
    expect(text).toContain('имён: 120 · адресов: 150')
    expect(text).toContain('в группы: 7 (2 шт.)')
    expect(text).toContain('9/10 успешно')
    expect(text).toContain('пропущено (блокировки AGH, служебные и LAN-адреса, устаревшие): 10')
    expect(text).not.toContain('Установить')
    expect(text).not.toContain('Загрузить архив')
    expect((w.find('input[type="text"], input:not([type])').element as HTMLInputElement).value).toBe('http://192.168.1.2:3000')
  })

  it('ошибка опроса видна только у включённой интеграции', async () => {
    stubApi({ enabled: true, url: 'http://x:3000', healthy: false, lastError: 'AdGuard Home отклонил логин/пароль (HTTP 401)' })
    const on = mount(SystemAgh)
    await flushPromises()
    expect(on.text()).toContain('AdGuard Home отклонил логин/пароль')
    expect(on.text()).toContain('нет опроса')

    stubApi({ enabled: false, url: 'http://x:3000', healthy: false, lastError: 'устаревшая ошибка' })
    const off = mount(SystemAgh)
    await flushPromises()
    expect(off.text()).not.toContain('устаревшая ошибка')
    expect(off.text()).toContain('выключено')
  })

  it('галка отправляет текущий адрес и не трогает пароль', async () => {
    const calls = stubApi({ enabled: false, url: 'http://192.168.1.2:3000', authConfigured: true, authUsername: 'admin' })
    const w = mount(SystemAgh)
    await flushPromises()
    await w.find('input[type="checkbox"]').setValue(true)
    await flushPromises()
    const post = calls.find(c => c.method === 'POST' && c.url.endsWith('/agh/settings'))
    expect(post?.body).toMatchObject({ enabled: true, aghUrl: 'http://192.168.1.2:3000', username: 'admin', password: null })
  })

  it('проверка соединения берёт значения формы, в том числе несохранённый пароль', async () => {
    const calls = stubApi(
      { enabled: false, url: 'http://192.168.1.2:3000', authUsername: 'admin' },
      { '/agh/check': { connection: 'error', error: 'Неверные логин/пароль AdGuard Home (HTTP 401)' } },
    )
    const w = mount(SystemAgh)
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
    stubApi({ enabled: false, url: 'http://192.168.1.2:3000' })
    const w = mount(SystemAgh)
    await flushPromises()
    const input = w.find('input[type="text"], input:not([type])')
    await input.setValue('http://10.0.0.5:3000')
    vi.advanceTimersByTime(16000)
    await flushPromises()
    expect((input.element as HTMLInputElement).value).toBe('http://10.0.0.5:3000')
  })
})
