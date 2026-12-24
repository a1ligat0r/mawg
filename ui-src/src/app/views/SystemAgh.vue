<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { UiBadge, UiButton, UiHint, UiInput, UiSelect, type UiSelectOption } from '../../components/ui'
import { api } from '../../api/client'
import { useConfirm } from '../../stores/confirm'
import { useToast } from '../../stores/toast'

const props = defineProps<{ busyId: string; runInstall: (payload: { id: string }) => Promise<void> }>()

type Stats = {
  poll_attempts?: number; poll_ok?: number; poll_entries?: number; a_questions?: number; a_answers?: number
  accepted_observations?: number; skipped_blocked?: number; skipped_reserved?: number; skipped_stale?: number
  bad_entries?: number; skipped_filtered?: number; poll_error?: string; table?: { names?: number; addresses?: number; memory?: number }
}
type Status = {
  installed?: boolean; managed?: boolean; enabled: boolean; healthy?: boolean; running?: boolean; manuallyStopped?: boolean
  url: string; aghUrl: string; authConfigured?: boolean; authUsername?: string; arch?: string
  coverScope?: 'group' | 'all'; aghConnectionError?: string
  domainFilter?: boolean; filter?: { mode?: 'list' | 'all'; patterns?: number; reason?: string }
  probe?: boolean; probeDns?: string; probeServer?: string
  probeStats?: { names?: number; resolved?: number; addresses?: number; failed?: number; pending?: number; lastError?: string }
  outdated?: boolean; stats?: Stats
  learned?: { total?: number; groups?: Record<string, number> }; lastError?: string; lastOk?: string
}
type Check = { connection: 'connected' | 'disconnected' | 'error'; error?: string }
type Release = { tag?: string; updateAvailable?: boolean; asset?: { name: string } | null }
const { confirm } = useConfirm()
const { push } = useToast()
const status = ref<Status | null>(null)
const release = ref<Release | null>(null)
const collectorURL = ref('http://127.0.0.1:8097')
const aghURL = ref('')
const username = ref('')
const password = ref('')
const enabled = ref(false)
const busy = ref('')
const refreshBusy = ref(false)
const archiveInput = ref<HTMLInputElement | null>(null)
const saving = ref(false)
const checking = ref(false)
const coverScope = ref<'group' | 'all'>('group')
const domainFilter = ref(true)
const probe = ref(false)
const probeDns = ref('')
const coverOptions: UiSelectOption[] = [
  { value: 'group', label: 'Только группа домена', hint: 'Адрес не пишется, если его уже накрывает подсеть пользователя в группе, где сработал домен. Подсети других групп ничего не решают. Каждая группа домена получает свой экземпляр адреса, дубли между группами возможны.' },
  { value: 'all', label: 'Все группы', hint: 'Адрес пишется один раз: в самую приоритетную группу из тех, где сработал домен. Не пишется, если его уже накрывает подсеть пользователя или правило sniq любой включённой группы.' },
]
const check = ref<Check | null>(null)
let timer: ReturnType<typeof setInterval> | undefined
const installed = computed(() => !!status.value?.installed)
const learnedGroups = computed(() => Object.values(status.value?.learned?.groups || {}).filter(n => n > 0).length)
const skipped = computed(() => {
  const st = status.value?.stats
  return (st?.skipped_blocked || 0) + (st?.skipped_reserved || 0) + (st?.skipped_stale || 0)
})

// Форма заполняется из статуса при первой загрузке и после сохранения (fill=true):
// фоновое обновление не должно затирать то, что пользователь сейчас печатает.
let formLoaded = false
async function refresh(fill = false): Promise<void> {
  if (refreshBusy.value) return
  refreshBusy.value = true
  try {
    status.value = await api<Status>('GET', '/agh/status')
    if (!formLoaded || fill) {
      formLoaded = true
      collectorURL.value = status.value.url || collectorURL.value
      aghURL.value = status.value.aghUrl || ''
      username.value = status.value.authUsername || ''
      enabled.value = status.value.enabled
      coverScope.value = status.value.coverScope === 'all' ? 'all' : 'group'
      domainFilter.value = status.value.domainFilter !== false
      probe.value = !!status.value.probe
      probeDns.value = status.value.probeDns || ''
    }
  } catch (e) { push(e instanceof Error ? e.message : 'Не удалось прочитать статус AGH', true) }
  finally { refreshBusy.value = false }
}
async function loadRelease(): Promise<void> {
  try { release.value = await api<Release>('GET', '/agh/releases') } catch { release.value = null }
}
onMounted(() => { void refresh(); void loadRelease(); timer = setInterval(() => { void refresh() }, 15000) })
onUnmounted(() => { if (timer) clearInterval(timer) })
watch(installed, v => { if (v) void loadRelease() })

async function save(passwordValue: string | null = null): Promise<boolean> {
  if (saving.value) return false
  saving.value = true
  try {
    await api('POST', '/agh/settings', {
      enabled: enabled.value, collectorUrl: collectorURL.value, aghUrl: aghURL.value,
      username: username.value, password: passwordValue,
    })
    password.value = ''
    check.value = null
    await refresh(true)
    push(installed.value ? 'Настройки AGH сохранены; коллектор применил их' : 'Настройки AGH сохранены; применятся при установке')
    return true
  } catch (e) { push(e instanceof Error ? e.message : 'Ошибка сохранения AGH', true); return false }
  finally { saving.value = false }
}
async function toggle(v: boolean): Promise<void> {
  enabled.value = v
  if (!await save(null)) enabled.value = !!status.value?.enabled
}
// Область учёта подсетей меняется сразу, без кнопки: остальные поля запроса не
// передаются и не меняются (сервер оставляет пропущенное как есть).
async function changeScope(v: string): Promise<void> {
  const next = v === 'all' ? 'all' : 'group'
  const prev = coverScope.value
  coverScope.value = next
  try {
    await api('POST', '/agh/settings', { coverScope: next })
    push(next === 'all' ? 'Подсети всех групп учитываются при записи адресов' : 'Подсети учитываются только в группе домена')
  } catch (e) {
    coverScope.value = prev
    push(e instanceof Error ? e.message : 'Не удалось сохранить настройку', true)
  }
}
// Фильтр доменов демона: меняется сразу, остальные поля запроса не передаются.
async function changeDomainFilter(v: boolean): Promise<void> {
  const prev = domainFilter.value
  domainFilter.value = v
  try {
    await api('POST', '/agh/settings', { domainFilter: v })
    push(v ? 'Демон хранит только пары доменов из правил групп' : 'Демон хранит все DNS-ответы')
  } catch (e) {
    domainFilter.value = prev
    push(e instanceof Error ? e.message : 'Не удалось сохранить настройку', true)
  }
}
const filterLine = computed(() => {
  const f = status.value?.filter
  if (!f?.mode) return ''
  if (f.mode === 'list') return `Фильтр доменов: ${f.patterns || 0} шаблонов, отброшено ответов: ${status.value?.stats?.skipped_filtered || 0}`
  return `Фильтр доменов: демон принимает всё${f.reason ? ' (' + f.reason + ')' : ''}`
})
// Опрос доменов: mawg сам резолвит имена из правил групп. Меняется отдельно от остальных полей.
async function saveProbe(patch: { probe?: boolean; probeDns?: string }, done: string): Promise<boolean> {
  try {
    await api('POST', '/agh/settings', patch)
    push(done)
    return true
  } catch (e) {
    push(e instanceof Error ? e.message : 'Не удалось сохранить настройку', true)
    return false
  }
}
async function changeProbe(v: boolean): Promise<void> {
  const prev = probe.value
  probe.value = v
  if (!await saveProbe({ probe: v }, v ? 'Опрос доменов включён' : 'Опрос доменов выключен')) probe.value = prev
}
const probeLine = computed(() => {
  if (!status.value?.probe) return ''
  const p = status.value.probeStats
  if (!p) return `Опрос доменов включён (DNS ${status.value.probeServer || 'не задан'}), первый проход в ближайшую минуту`
  return `Опрос доменов (DNS ${status.value.probeServer || '—'}): имён ${p.names || 0}, с адресами ${p.resolved || 0}, адресов ${p.addresses || 0}, в очереди ${p.pending || 0}` + (p.failed ? `, сбоев ${p.failed}` : '')
})
async function runCheck(): Promise<void> {
  if (checking.value) return
  checking.value = true
  try {
    check.value = await api<Check>('POST', '/agh/check', {
      aghUrl: aghURL.value, username: username.value, password: password.value || null,
    })
  } catch (e) { check.value = { connection: 'error', error: e instanceof Error ? e.message : String(e) } }
  finally { checking.value = false }
}
async function request(action: string): Promise<void> {
  if (busy.value) return
  if (action === 'uninstall' || action === 'stop') {
    const ok = await confirm({
      title: action === 'uninstall' ? 'Удалить коллектор AGH?' : 'Остановить коллектор AGH?',
      text: action === 'uninstall'
        ? 'Будут удалены бинарь, служба и конфигурация коллектора. Правила, созданные источником AGH, будут сняты. Сам AdGuard Home не затрагивается.'
        : 'Сбор новых DNS-ответов остановится. MAWG не будет перезапускать коллектор автоматически; автозапуск службы при загрузке роутера останется включён.',
      okLabel: action === 'uninstall' ? 'Удалить' : 'Остановить',
    })
    if (!ok) return
  }
  busy.value = action
  try {
    await api('POST', '/agh/power', { action })
    push(action === 'uninstall' ? 'Коллектор AGH удалён' : action === 'stop' ? 'Коллектор остановлен' : 'Готово')
    await refresh()
  } catch (e) { push(e instanceof Error ? e.message : String(e), true) }
  finally { busy.value = '' }
}
async function install(): Promise<void> {
  if (props.busyId) return
  const updating = installed.value
  const ok = await confirm({
    title: updating ? 'Обновить коллектор AGH?' : 'Установить коллектор AGH?',
    text: 'MAWG скачает последний совместимый архив из GitHub Releases, проверит бинарь запуском версии и установит службу с автозапуском.',
    okLabel: updating ? 'Обновить' : 'Установить',
  })
  if (!ok) return
  // при обновлении введённые, но не сохранённые значения применяются до замены; первая установка
  // идёт без настроек (карточка их скрывает до установки), адрес вводится после неё
  if (updating && !await save(password.value || null)) return
  await props.runInstall({ id: 'agh-for-mawg' })
  await refresh(true)
  await loadRelease()
}
function selectArchive(): void {
  archiveInput.value?.click()
}

async function upload(e: Event): Promise<void> {
  const el = e.target as HTMLInputElement
  const file = el.files?.[0]; el.value = ''
  if (!file) return
  const ok = await confirm({ title: 'Установить из архива?', text: file.name + ' будет установлен как системная служба AGH.', okLabel: 'Установить' })
  if (!ok) return
  if (!await save(password.value || null)) return
  busy.value = 'archive'
  try {
    const form = new FormData(); form.append('file', file, file.name)
    const response = await fetch('/api/v1/agh/upload', { method: 'POST', body: form })
    const result = await response.json() as {ok?: boolean; error?: string; version?: string}
    if (!response.ok || !result.ok) throw new Error(result.error || 'Установка из архива не удалась')
    push('Коллектор AGH установлен. Укажите адрес AdGuard Home в настройках карточки')
    await refresh(); await loadRelease()
  } catch (err) { push(err instanceof Error ? err.message : String(err), true) }
  finally { busy.value = '' }
}
</script>

<template>
  <div class="sect aghsect">
    <span>AdGuard Home — DNS-журнал</span>
    <span class="coresect-btns">
      <div class="upload-label">
        <input ref="archiveInput" type="file" accept=".tar.gz,.gz" hidden @change="upload">
        <UiButton :busy="busy === 'archive'" @click="selectArchive">Загрузить архив</UiButton>
      </div>
      <UiButton v-if="installed" :busy="checking" :disabled="checking || !aghURL" @click="runCheck">Проверить соединение</UiButton>
      <UiButton :busy="refreshBusy" :disabled="refreshBusy" @click="refresh()">Обновить статус</UiButton>
    </span>
  </div>
  <div class="aghrow">
    <div class="coreline">
      <b>agh-for-mawg</b>
      <UiBadge v-if="installed && !status?.managed" text="не установлен MAWG" variant="warn" />
      <UiBadge :text="!installed ? 'не установлен' : status?.healthy ? 'работает' : status?.manuallyStopped ? 'остановлен' : 'не отвечает'" :variant="status?.healthy ? 'ok' : status?.manuallyStopped ? 'warn' : 'muted'" />
      <UiBadge v-if="status?.stats?.table" :text="`имён: ${status.stats.table.names || 0} · адресов: ${status.stats.table.addresses || 0} · память: ${Math.ceil((status.stats.table.memory || 0) / 1024)} КБ`" variant="info" />
      <UiBadge v-if="status?.learned?.total" :text="`в группы: ${status.learned.total} (${learnedGroups} шт.)`" variant="ok" />
      <UiBadge v-if="release?.updateAvailable" text="доступно обновление" variant="info" />
      <UiBadge v-if="status?.outdated" text="старая версия коллектора" variant="warn" tooltip="Работает, но без диагностики опроса и счётчиков пропусков. Обновите коллектор." />
      <UiBadge v-if="check?.connection === 'connected'" text="AdGuard Home: Подключен" variant="ok" />
      <UiBadge v-else-if="check?.connection === 'error'" text="AdGuard Home: Ошибка" variant="err" :tooltip="check.error" />
      <UiBadge v-else-if="check?.connection === 'disconnected'" text="AdGuard Home: Не подключён" variant="warn" :tooltip="check.error" />
    </div>
    <p class="hint">Коллектор читает журнал AdGuard Home и передаёт MAWG реальные DNS A-ответы. Настройки DNS клиентов и upstream AGH не меняются. SNIQ остаётся независимым источником.</p>
    <p v-if="status?.stats?.poll_attempts !== undefined" class="pollhint" :class="{ pollerr: !!status.stats.poll_error }">
      Опрос журнала: {{ status.stats.poll_ok || 0 }}/{{ status.stats.poll_attempts }} успешно · записей: {{ status.stats.poll_entries || 0 }} · A-запросов: {{ status.stats.a_questions || 0 }} · A-ответов: {{ status.stats.a_answers || 0 }} · принятых пар: {{ status.stats.accepted_observations || 0 }}<span v-if="status.stats.skipped_blocked !== undefined"> · пропущено (блокировки AGH, служебные и LAN-адреса, устаревшие): {{ skipped }}</span>
    </p>
    <p v-if="installed && filterLine" class="pollhint">{{ filterLine }}</p>
    <p v-if="installed && probeLine" class="pollhint">{{ probeLine }}</p>
    <div v-if="installed && status?.probe && status?.probeStats?.failed && status?.probeStats?.lastError" class="coreerr">{{ status.probeStats.lastError }}</div>
    <div v-if="installed && status?.aghConnectionError" class="coreerr">{{ status.aghConnectionError }}</div>
    <div v-if="status?.enabled && installed && status?.lastError" class="coreerr">{{ status.lastError }}</div>
    <div v-if="check?.error" class="coreerr">{{ check.error }}</div>
    <div v-if="installed" class="coreact">
      <UiButton v-if="!status?.healthy" variant="primary" :busy="busy === 'start' || busy === 'restart'" @click="request('start')">Запустить</UiButton>
      <UiButton v-if="status?.healthy" :busy="busy === 'stop'" @click="request('stop')">Остановить</UiButton>
      <UiButton v-if="release?.updateAvailable" :busy="props.busyId === 'agh-for-mawg'" :disabled="!!props.busyId" @click="install">Обновить</UiButton>
      <UiButton v-if="status?.managed" variant="danger" :busy="busy === 'uninstall'" @click="request('uninstall')">Удалить</UiButton>
    </div>
    <div v-else class="coreact">
      <UiButton variant="primary" :busy="props.busyId === 'agh-for-mawg'" :disabled="!!props.busyId" @click="install">Установить</UiButton>
      <UiHint text="или строкой в таблице зависимостей выше" />
    </div>
    <template v-if="installed">
    <label class="toggle"><input v-model="enabled" type="checkbox" :disabled="saving || (!aghURL && !status?.aghUrl)" @change="toggle(enabled)"> добавлять совпавшие адреса в группы MagiTrickle</label>
    <div class="access">
      <UiInput v-model="aghURL" label="Адрес AdGuard Home (без пути)" mono placeholder="http://192.168.1.2:3000" class="access-url" />
      <UiHint text="Протокол, IP/домен и порт (только http://). Путь /control/querylog добавляется автоматически." />
      <div class="access-creds">
        <UiInput v-model="username" label="Логин AGH" placeholder="пользователь AdGuard Home" />
        <UiInput v-model="password" type="password" label="Пароль AGH" placeholder="пусто — не менять" />
      </div>
      <UiButton variant="primary" :busy="saving" @click="save(password || null)">Сохранить настройки AGH</UiButton>
      <UiButton v-if="status?.authConfigured" :disabled="saving" @click="save('')">Очистить авторизацию</UiButton>
    </div>
    <div class="access">
      <UiInput v-model="collectorURL" label="Локальный API коллектора (MAWG)" mono placeholder="http://127.0.0.1:8097" class="access-url" />
      <UiHint text="Адрес демона на самом роутере (только 127.0.0.1), не адрес AdGuard Home. Порт передаётся демону в конфиге." />
      <UiButton variant="primary" :busy="saving" @click="save(null)">Сохранить URL</UiButton>
    </div>
    <div class="access">
      <UiSelect :model-value="coverScope" label="Подсети пользователя при записи адресов" :options="coverOptions" class="access-url" @update:model-value="changeScope" />
      <UiHint text="Какие подсети пользователя считаются «уже маршрутизируется»: выученный адрес под такой подсетью отдельным /32 не пишется." />
    </div>
    <label class="toggle"><input :checked="domainFilter" type="checkbox" @change="changeDomainFilter(($event.target as HTMLInputElement).checked)"> фильтровать журнал по доменам групп: демон хранит только пары, которые могут совпасть с правилами (экономит его таблицу; regex-правило выключает фильтр)</label>
    <label class="toggle"><input :checked="probe" type="checkbox" @change="changeProbe(($event.target as HTMLInputElement).checked)"> опрашивать домены из списка групп: MAWG сам резолвит их через DNS AdGuard Home и добавляет адреса, даже если клиенты их ещё не запрашивали</label>
    <div v-if="probe" class="access">
      <UiInput v-model="probeDns" label="DNS-сервер для опроса" mono :placeholder="'авто: ' + (status?.probeServer || 'адрес AdGuard Home:53')" class="access-url" />
      <UiHint text="Пусто - адрес AdGuard Home, порт 53. Резолвятся только домены (domain) и корни namespace: поддомены, wildcard и regex перечислить нельзя. Ответ для роутера может отличаться от ответа клиентам." />
      <UiButton @click="saveProbe({ probeDns: probeDns }, 'DNS-сервер опроса сохранён')">Сохранить DNS</UiButton>
    </div>
    </template>
  </div>
</template>

<style scoped>
.sect{font-weight:600;font-size:13px;margin:16px 0 6px}
.aghsect{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.coresect-btns,.coreact{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.upload-label{display:inline-flex;cursor:pointer}
.aghrow{padding:8px 0 4px;border-bottom:1px dashed var(--border)}
.coreline{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.coreerr{color:var(--warn);font-size:12px;margin-top:4px;word-break:break-word}
.hint{font-size:12px;color:var(--dim);margin:5px 0 10px}.pollhint{font-size:11px;color:var(--dim);margin:4px 0 8px;overflow-wrap:anywhere}.pollhint.pollerr{color:var(--warn)}
.toggle{display:flex;align-items:center;gap:7px;margin-top:8px;font-size:12px}
.access{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;margin-top:8px}
.access-url{flex:1 1 320px}
/* логин и пароль - всегда в одной строке (две равные колонки), в том числе на узком экране */
.access-creds{flex:1 1 100%;display:grid;grid-template-columns:1fr 1fr;gap:10px;min-width:0}
.access-creds > *{min-width:0}
</style>
