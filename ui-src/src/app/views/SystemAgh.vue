<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { UiBadge, UiButton, UiHint, UiInput } from '../../components/ui'
import { api } from '../../api/client'
import { useToast } from '../../stores/toast'

type Stats = {
  pollAttempts?: number; pollOk?: number; entries?: number; aQuestions?: number; aAnswers?: number
  accepted?: number; skippedBlocked?: number; skippedReserved?: number; skippedStale?: number
  names?: number; addresses?: number; evicted?: number
}
type Status = {
  enabled: boolean; url: string; authConfigured?: boolean; authUsername?: string
  healthy?: boolean; lastError?: string; lastOk?: string
  learned?: { total?: number; groups?: Record<string, number> }; stats?: Stats
}
type Check = { connection: 'connected' | 'disconnected' | 'error'; error?: string }

const { push } = useToast()
const status = ref<Status | null>(null)
const aghURL = ref('')
const username = ref('')
const password = ref('')
const enabled = ref(false)
const saving = ref(false)
const checking = ref(false)
const check = ref<Check | null>(null)
let timer: ReturnType<typeof setInterval> | undefined

const learnedGroups = computed(() => Object.values(status.value?.learned?.groups || {}).filter(n => n > 0).length)
const skipped = computed(() => {
  const s = status.value?.stats
  return (s?.skippedBlocked || 0) + (s?.skippedReserved || 0) + (s?.skippedStale || 0)
})

// Форма заполняется из статуса один раз: фоновое обновление не должно затирать то, что пользователь печатает.
let formLoaded = false
async function refresh(): Promise<void> {
  try {
    status.value = await api<Status>('GET', '/agh/status')
    if (!formLoaded) {
      formLoaded = true
      aghURL.value = status.value.url || ''
      username.value = status.value.authUsername || ''
      enabled.value = status.value.enabled
    }
  } catch (e) { push(e instanceof Error ? e.message : 'Не удалось прочитать статус AdGuard Home', true) }
}
onMounted(() => { void refresh(); timer = setInterval(() => { void refresh() }, 15000) })
onUnmounted(() => { if (timer) clearInterval(timer) })

async function save(passwordValue: string | null = null): Promise<boolean> {
  if (saving.value) return false
  saving.value = true
  try {
    await api('POST', '/agh/settings', {
      enabled: enabled.value, aghUrl: aghURL.value, username: username.value, password: passwordValue,
    })
    password.value = ''
    check.value = null
    const s = await api<Status>('GET', '/agh/status')
    status.value = s
    aghURL.value = s.url || aghURL.value
    push('Настройки AdGuard Home сохранены')
    return true
  } catch (e) {
    enabled.value = !!status.value?.enabled
    push(e instanceof Error ? e.message : 'Ошибка сохранения', true)
    return false
  } finally { saving.value = false }
}
async function toggle(v: boolean): Promise<void> {
  enabled.value = v
  await save(null)
}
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
</script>

<template>
  <div class="sect aghsect">
    <span>AdGuard Home — DNS-журнал</span>
    <span class="coresect-btns">
      <UiButton :busy="checking" :disabled="checking || !aghURL" @click="runCheck">Проверить соединение</UiButton>
    </span>
  </div>
  <div class="aghrow">
    <div class="coreline">
      <UiBadge v-if="!status?.enabled" text="выключено" variant="muted" />
      <UiBadge v-else-if="status?.healthy" text="опрос идёт" variant="ok" />
      <UiBadge v-else text="нет опроса" variant="warn" :tooltip="status?.lastError || 'Ждём первого ответа AdGuard Home'" />
      <UiBadge v-if="check?.connection === 'connected'" text="проверка: подключено" variant="ok" />
      <UiBadge v-else-if="check?.connection === 'error'" text="проверка: ошибка" variant="err" :tooltip="check.error" />
      <UiBadge v-else-if="check?.connection === 'disconnected'" text="проверка: не подключён" variant="warn" :tooltip="check.error" />
      <UiBadge v-if="status?.stats" :text="`имён: ${status.stats.names || 0} · адресов: ${status.stats.addresses || 0}`" variant="info" />
      <UiBadge v-if="status?.learned?.total" :text="`в группы: ${status.learned.total} (${learnedGroups} шт.)`" variant="ok" />
      <UiBadge v-if="status?.lastOk" :text="`последний опрос: ${status.lastOk} назад`" variant="muted" />
    </div>
    <p class="hint">MAWG сам читает журнал запросов AdGuard Home и по реальным DNS A-ответам добавляет адреса в группы MagiTrickle. Ничего не устанавливается, на диск ничего не пишется. Настройки DNS клиентов и upstream AdGuard Home не меняются. SNIQ остаётся независимым источником.</p>
    <p v-if="status?.stats?.pollAttempts" class="pollhint">
      Опрос: {{ status.stats.pollOk || 0 }}/{{ status.stats.pollAttempts }} успешно · записей: {{ status.stats.entries || 0 }} · A-запросов: {{ status.stats.aQuestions || 0 }} · A-ответов: {{ status.stats.aAnswers || 0 }} · пропущено (блокировки AGH, служебные и LAN-адреса, устаревшие): {{ skipped }}
    </p>
    <div v-if="status?.enabled && status?.lastError" class="coreerr">{{ status.lastError }}</div>
    <div v-if="check?.error" class="coreerr">{{ check.error }}</div>
    <label class="toggle"><input v-model="enabled" type="checkbox" :disabled="saving || (!aghURL && !status?.url)" @change="toggle(enabled)"> добавлять совпавшие адреса в группы MagiTrickle</label>
    <div class="access">
      <UiInput v-model="aghURL" label="Адрес AdGuard Home (без пути)" mono placeholder="http://192.168.1.2:3000" class="access-url" />
      <UiHint text="Протокол, IP/домен и порт. Путь /control/querylog добавляется автоматически." />
      <UiInput v-model="username" label="Логин" placeholder="пользователь AdGuard Home" class="access-auth" />
      <UiInput v-model="password" type="password" label="Пароль" placeholder="пусто — не менять" class="access-auth" />
      <UiButton variant="primary" :busy="saving" @click="save(password || null)">Сохранить</UiButton>
      <UiButton v-if="status?.authConfigured" :disabled="saving" @click="save('')">Очистить авторизацию</UiButton>
    </div>
  </div>
</template>

<style scoped>
.sect{font-weight:600;font-size:13px;margin:16px 0 6px}
.aghsect{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.coresect-btns{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.aghrow{padding:8px 0 4px;border-bottom:1px dashed var(--border)}
.coreline{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.coreerr{color:var(--warn);font-size:12px;margin-top:4px;word-break:break-word}
.hint{font-size:12px;color:var(--dim);margin:5px 0 10px}
.pollhint{font-size:11px;color:var(--dim);margin:4px 0 8px;overflow-wrap:anywhere}
.toggle{display:flex;align-items:center;gap:7px;margin-top:8px;font-size:12px}
.access{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;margin-top:8px}
.access-url{flex:1 1 320px}
.access-auth{flex:1 1 160px}
</style>
