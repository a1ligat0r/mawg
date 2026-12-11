<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { UiBadge, UiButton, UiHint, UiInput } from '../../components/ui'
import { api } from '../../api/client'
import { useConfirm } from '../../stores/confirm'
import { useToast } from '../../stores/toast'

const props = defineProps<{ busyId: string; runInstall: (payload: { id: string }) => Promise<void> }>()

type Status = {
  installed?: boolean; managed?: boolean; enabled: boolean; healthy?: boolean; running?: boolean; manuallyStopped?: boolean
  url: string; aghUrl: string; authConfigured?: boolean; aghConnection?: "connected" | "disconnected" | "error"; aghConnectionError?: string; stats?: { table?: { names?: number; addresses?: number; memory?: number } }; authUsername?: string; arch?: string; version?: string
  learned?: { total?: number; groups?: Record<string, number> }; lastError?: string
  connection?: { state: string; detail?: string }
}
type Release = { tag?: string; updateAvailable?: boolean; asset?: { name: string } | null }
const { confirm } = useConfirm()
const { push } = useToast()
const status = ref<Status | null>(null)
const release = ref<Release | null>(null)
const collectorURL = ref('http://127.0.0.1:8097')
const aghURL = ref('http://192.168.1.2:3000')
const username = ref('')
const password = ref('')
const enabled = ref(false)
const busy = ref('')
const refreshBusy = ref(false)
const archiveInput = ref<HTMLInputElement | null>(null)
const saving = ref(false)
const installed = computed(() => !!status.value?.installed)
const learnedGroups = computed(() => Object.values(status.value?.learned?.groups || {}).filter(n => n > 0).length)

async function refresh(): Promise<void> {
  if (refreshBusy.value) return
  refreshBusy.value = true
  try {
    status.value = await api<Status>('GET', '/agh/status')
    collectorURL.value = status.value.url || collectorURL.value
    aghURL.value = status.value.aghUrl || aghURL.value
    username.value = status.value.authUsername || username.value
    enabled.value = status.value.enabled
  } catch (e) { push(e instanceof Error ? e.message : 'Не удалось прочитать статус AGH', true) }
  finally { refreshBusy.value = false }
}
async function loadRelease(): Promise<void> {
  try { release.value = await api<Release>('GET', '/agh/releases') } catch { release.value = null }
}
onMounted(() => { void refresh(); void loadRelease() })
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
    await refresh()
    push('Настройки AGH сохранены; конфигурация коллектора обновлена')
    return true
  } catch (e) { push(e instanceof Error ? e.message : 'Ошибка сохранения AGH', true); return false }
  finally { saving.value = false }
}
async function toggle(v: boolean): Promise<void> {
  enabled.value = v
  await save(null)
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
  if (!await save(password.value || null)) return
  await props.runInstall({ id: 'agh-for-mawg' })
  await refresh()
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
    push('Коллектор AGH установлен: ' + (result.version || 'готово'))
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
      <UiButton :busy="refreshBusy" :disabled="refreshBusy" @click="refresh">Обновить статус</UiButton>
    </span>
  </div>
  <div class="aghrow">
    <div class="coreline">
      <b>agh-for-mawg</b>
      <UiBadge v-if="installed" :text="status?.version || 'установлен'" variant="info" />
      <UiBadge v-if="status?.aghConnection === 'connected'" text="AdGuard Home: Подключен" variant="ok" />
      <UiBadge v-else-if="status?.aghConnection === 'error'" text="AdGuard Home: Ошибка" variant="err" :tooltip="status?.aghConnectionError || 'Ошибка подключения к AdGuard Home'" />
      <UiBadge v-else-if="status?.aghConnection === 'disconnected'" text="AdGuard Home: Не подключён" variant="warn" :tooltip="status?.aghConnectionError || 'AdGuard Home недоступен'" />
      <UiBadge v-if="installed && !status?.managed" text="не установлен MAWG" variant="warn" />
      <UiBadge :text="!installed ? 'не установлен' : status?.healthy ? 'работает' : status?.manuallyStopped ? 'остановлен' : 'не отвечает'" :variant="status?.healthy ? 'ok' : status?.manuallyStopped ? 'warn' : 'muted'" />
      <UiBadge v-if="installed && status?.connection?.state === 'connected'" text="AGH: подключен" variant="ok" tooltip="Связь с API AdGuard Home работает." />
      <UiBadge v-else-if="installed && status?.connection?.state === 'auth_error'" text="AGH: ошибка авторизации" variant="err" :tooltip="status.connection.detail" />
      <UiBadge v-else-if="installed && status?.connection?.state === 'unreachable'" text="AGH: не подключен" variant="warn" :tooltip="status.connection.detail" />
      <UiBadge v-else-if="installed && status?.connection?.state === 'api_error'" text="AGH: ошибка API" variant="err" :tooltip="status.connection.detail" />
      <UiBadge v-else-if="installed && status?.connection?.state === 'config_error'" text="AGH: ошибка адреса" variant="err" :tooltip="status.connection.detail" />
      <UiBadge v-else-if="installed" text="AGH: не проверен" variant="muted" tooltip="Статус подключения пока не получен." />
      <UiBadge v-if="status?.stats?.table" :text="`имён: ${status.stats.table.names || 0} · адресов: ${status.stats.table.addresses || 0} · память: ${Math.ceil((status.stats.table.memory || 0) / 1024)} КБ`" variant="info" />
      <UiBadge v-if="status?.learned?.total" :text="`в группы: ${status.learned.total} (${learnedGroups} шт.)`" variant="ok" />
      <UiBadge v-if="release?.updateAvailable" text="доступно обновление" variant="info" />
    </div>
    <p class="hint">Коллектор читает журнал AdGuard Home и передаёт MAWG реальные DNS A-ответы. Настройки DNS клиентов и upstream AGH не меняются. SNIQ остаётся независимым источником.</p>
    <div v-if="status?.lastError" class="coreerr">{{ status.lastError }}</div>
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
      <label class="toggle"><input v-model="enabled" type="checkbox" :disabled="saving" @change="toggle(enabled)"> добавлять совпавшие адреса в группы MagiTrickle</label>
      <div class="access">
      <UiInput v-model="aghURL" label="Адрес AdGuard Home (без пути)" mono placeholder="http://192.168.1.2:3000" class="access-url" />
      <UiHint text="Укажите только протокол, IP/домен и порт. Путь /control/querylog?limit=1000 добавляется автоматически." />
      <UiInput v-model="username" label="Логин AGH" placeholder="пользователь AdGuard Home" class="access-auth" />
      <UiInput v-model="password" type="password" label="Пароль AGH" placeholder="пусто — не менять" class="access-auth" />
      <UiButton variant="primary" :busy="saving" @click="save(password || null)">Сохранить настройки AGH</UiButton>
      <UiButton v-if="status?.authConfigured" :disabled="saving" @click="save('')">Очистить авторизацию</UiButton>
    </div>
    <div class="access">
      <UiInput v-model="collectorURL" label="Локальный API коллектора (MAWG)" mono placeholder="http://127.0.0.1:8097" class="access-url" />
      <UiHint text="Это адрес демона на роутере, не адрес самого AdGuard Home." />
      <UiButton variant="primary" :busy="saving" @click="save(null)">Сохранить URL</UiButton>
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
.hint{font-size:12px;color:var(--dim);margin:5px 0 10px}\n.toggle{display:flex;align-items:center;gap:7px;margin-top:8px;font-size:12px}
.access{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;margin-top:8px}
.access-url{flex:1 1 320px}.access-auth{flex:1 1 160px}
</style>
