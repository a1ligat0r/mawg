import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import SystemAgh from './SystemAgh.vue'

vi.mock('../../stores/confirm', () => ({
  useConfirm: () => ({ confirm: async () => true }),
}))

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

  it('не установлен: настройки и проверка скрыты, ошибок нет', async () => {
    stubApi({ ...base, installed: false, lastError: 'демон не отвечает' })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    expect(w.text()).toContain('не установлен')
    expect(w.text()).not.toContain('демон не отвечает')
    expect(w.find('input[placeholder="http://192.168.1.2:3000"]').exists()).toBe(false)
    expect(w.find('input[type="password"]').exists()).toBe(false)
    expect(w.find('.psel-btn').exists()).toBe(false)
    expect(w.findAll('button').some(b => b.text().includes('Проверить соединение'))).toBe(false)
    expect(w.findAll('button').some(b => b.text() === 'Установить')).toBe(true)
  })

  it('установка не требует адреса AdGuard Home: он вводится после неё', async () => {
    stubApi({ ...base, installed: false })
    const run = vi.fn(async () => {})
    const calls = stubApi({ ...base, installed: false })
    const w = mount(SystemAgh, { props: { busyId: '', runInstall: run } })
    await flushPromises()
    await w.findAll('button').find(b => b.text() === 'Установить')!.trigger('click')
    await flushPromises()
    expect(run).toHaveBeenCalledWith({ id: 'agh-for-mawg' })
    expect(calls.some(c => c.method === 'POST' && c.url.endsWith('/agh/settings'))).toBe(false)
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
    expect(t).not.toContain('AdGuard Home: Подключен') // пассивного бейджа соединения нет
    expect(t).not.toContain('abc') // версии в карточке нет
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
    expect(w.text()).toContain('AdGuard Home отклонил логин/пароль') // текст ошибки опроса
    expect(w.text()).not.toContain('AdGuard Home: Ошибка') // бейдж только у явной проверки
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
      { ...base, installed: true, healthy: true, aghUrl: 'http://192.168.1.2:3000', authUsername: 'admin' },
      { '/agh/check': { connection: 'error', error: 'Неверные логин/пароль AdGuard Home (HTTP 401)' } },
    )
    const w = mount(SystemAgh, { props })
    await flushPromises()
    await w.find('input[type="password"]').setValue('new-secret')
    await w.findAll('button').find(b => b.text().includes('Проверить соединение'))!.trigger('click')
    await flushPromises()
    const post = calls.find(c => c.url.endsWith('/agh/check'))
    expect(post?.body).toMatchObject({ aghUrl: 'http://192.168.1.2:3000', username: 'admin', password: 'new-secret' })
    expect(w.text()).toContain('AdGuard Home: Ошибка')
    expect(w.text()).not.toContain('проверка:')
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

  it('успешная проверка соединения показывает «AdGuard Home: Подключен»', async () => {
    stubApi({ ...base, installed: true, healthy: true, aghUrl: 'http://192.168.1.2:3000' }, { '/agh/check': { connection: 'connected' } })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    expect(w.text()).not.toContain('AdGuard Home: Подключен')
    await w.findAll('button').find(b => b.text().includes('Проверить соединение'))!.trigger('click')
    await flushPromises()
    expect(w.text()).toContain('AdGuard Home: Подключен')
  })

  it('область учёта подсетей: переключение сохраняется сразу и не трогает остальное', async () => {
    const calls = stubApi({ ...base, installed: true, healthy: true, enabled: true, aghUrl: 'http://192.168.1.2:3000', coverScope: 'group' })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    expect(w.find('.psel-btn').text()).toContain('Только группа домена')
    await w.find('.psel-btn').trigger('click')
    await w.findAll('.psel-item').find(b => b.text().includes('Все группы'))!.trigger('click')
    await flushPromises()
    const post = calls.find(c => c.method === 'POST' && c.url.endsWith('/agh/settings'))
    expect(post?.body).toEqual({ coverScope: 'all' }) // без enabled/адреса/пароля
    expect(w.find('.psel-btn').text()).toContain('Все группы')
  })

  it('сохранённая область «все группы» отображается при загрузке', async () => {
    stubApi({ ...base, installed: true, healthy: true, aghUrl: 'http://192.168.1.2:3000', coverScope: 'all' })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    expect(w.find('.psel-btn').text()).toContain('Все группы')
  })

  it('логин и пароль AGH стоят в одной строке', async () => {
    stubApi({ ...base, installed: true, healthy: true, aghUrl: 'http://192.168.1.2:3000' })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    const row = w.find('.access-creds')
    expect(row.exists()).toBe(true)
    expect(row.find('input[type="password"]').exists()).toBe(true)
    expect(row.findAll('input').length).toBe(2) // логин и пароль в одном контейнере-строке
    expect(row.text()).toContain('Логин AGH')
    expect(row.text()).toContain('Пароль AGH')
  })

  it('фильтр доменов: состояние в строке статуса и переключатель без остальных полей', async () => {
    const calls = stubApi({
      ...base, installed: true, healthy: true, enabled: true, aghUrl: 'http://192.168.1.2:3000', domainFilter: true,
      filter: { mode: 'list', patterns: 12 }, stats: { poll_attempts: 2, poll_ok: 2, skipped_filtered: 345 },
    })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    expect(w.text()).toContain('Фильтр доменов: 12 шаблонов, отброшено ответов: 345')
    const box = w.findAll('input[type="checkbox"]').find(b => (b.element.parentElement?.textContent || '').includes('фильтровать журнал'))!
    expect((box.element as HTMLInputElement).checked).toBe(true)
    await box.setValue(false)
    await flushPromises()
    const post = calls.find(c => c.method === 'POST' && c.url.endsWith('/agh/settings'))
    expect(post?.body).toEqual({ domainFilter: false })
  })

  it('фильтр доменов: режим «принимает всё» с причиной', async () => {
    stubApi({
      ...base, installed: true, healthy: true, aghUrl: 'http://192.168.1.2:3000', domainFilter: true,
      filter: { mode: 'all', patterns: 0, reason: 'regex-правило (^cdn)' },
    })
    const w = mount(SystemAgh, { props })
    await flushPromises()
    expect(w.text()).toContain('Фильтр доменов: демон принимает всё (regex-правило (^cdn))')
  })
})
