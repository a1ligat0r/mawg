<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from '../../api/client'
import { useToast } from '../../stores/toast'

type AghStatus = {
  enabled: boolean
  url: string
  healthy?: boolean
  version?: string
  learned?: { total?: number; groups?: Record<string, number> }
  lastError?: string
}
const { push } = useToast()
const status = ref<AghStatus | null>(null)
const url = ref('http://127.0.0.1:8097')
const enabled = ref(false)
const busy = ref(false)
async function refresh(): Promise<void> {
  try {
    status.value = await api<AghStatus>('GET', '/agh/status')
    url.value = status.value.url || url.value
    enabled.value = status.value.enabled
  } catch (e) {
    push(e instanceof Error ? e.message : 'Не удалось прочитать статус AGH', true)
  }
}
async function save(): Promise<void> {
  if (busy.value) return
  busy.value = true
  try {
    await api('POST', '/agh/settings', { enabled: enabled.value, url: url.value })
    await refresh()
    push('Настройки AdGuard Home сохранены')
  } catch (e) {
    push(e instanceof Error ? e.message : 'Ошибка сохранения AGH', true)
  } finally {
    busy.value = false
  }
}
onMounted(() => { void refresh() })
</script>

<template>
  <section class="agh-card">
    <div class="head">
      <strong>AdGuard Home — DNS-журнал</strong>
      <span class="state" :class="status?.healthy ? 'ok' : 'bad'">{{ status?.healthy ? 'подключён' : 'нет связи' }}</span>
    </div>
    <p class="hint">Отдельный источник реальных DNS A-ответов. Клиенты продолжают использовать AGH как прежде; upstream роутера не меняется.</p>
    <label class="field">URL API коллектора на роутере
      <input v-model="url" spellcheck="false" placeholder="http://127.0.0.1:8097">
    </label>
    <label class="toggle"><input v-model="enabled" type="checkbox"> Сопоставлять наблюдения с правилами MagiTrickle</label>
    <div class="meta">
      <span>Записей: {{ status?.learned?.total ?? 0 }}</span>
      <span v-if="status?.version">Версия: {{ status.version }}</span>
    </div>
    <p v-if="status?.lastError" class="error">{{ status.lastError }}</p>
    <div class="actions">
      <button :disabled="busy" @click="save">Сохранить</button>
      <button :disabled="busy" @click="refresh">Обновить статус</button>
    </div>
  </section>
</template>

<style scoped>
.agh-card{margin-top:12px;padding:12px;border:1px solid var(--border);border-radius:8px;background:var(--panel2)}
.head{display:flex;justify-content:space-between;align-items:center;gap:8px}
.state{font-size:11px}.ok{color:var(--ok)}.bad{color:var(--warn)}
.hint{font-size:12px;color:var(--dim);margin:5px 0 10px}
.field{display:grid;gap:4px;color:var(--dim);font-size:12px}
.field input{width:100%;max-width:420px}
.toggle{display:flex;align-items:center;gap:7px;margin-top:10px;font-size:12px}
.meta{display:flex;gap:14px;color:var(--dim);font-size:11px;margin-top:9px}
.error{color:var(--err);font-size:11px}
.actions{display:flex;gap:7px;margin-top:10px}
</style>
