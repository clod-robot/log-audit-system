<template>
  <el-menu
    :default-active="activePath"
    :default-openeds="['manage-hub']"
    :collapse="collapse"
    :collapse-transition="false"
    background-color="#0d1b3a"
    text-color="#b0c4e8"
    active-text-color="#409eff"
    router
    @select="$emit('select')"
  >
    <el-menu-item v-for="item in plain" :key="item.path" :index="'/' + item.path">
      <el-icon><component :is="item.meta.icon" /></el-icon>
      <template #title>{{ item.meta.title }}</template>
    </el-menu-item>

    <el-sub-menu v-if="groups.length" index="manage-hub">
      <template #title>
        <el-icon><Tools /></el-icon>
        <span>管理中心</span>
      </template>
      <el-menu-item-group v-for="g in groups" :key="g.title" :title="g.title">
        <el-menu-item v-for="item in g.items" :key="item.path" :index="'/' + item.path">
          <el-icon><component :is="item.meta.icon" /></el-icon>
          <template #title>{{ item.meta.title }}</template>
        </el-menu-item>
      </el-menu-item-group>
    </el-sub-menu>
  </el-menu>
</template>

<script setup>
import { computed } from 'vue'
import { useRoute } from 'vue-router'

defineProps({
  plain: { type: Array, default: () => [] },
  groups: { type: Array, default: () => [] },
  collapse: { type: Boolean, default: false }
})
defineEmits(['select'])

const route = useRoute()
const activePath = computed(() => route.path)
</script>

<style scoped>
.el-menu { border-right: none; flex: 1; }
:deep(.el-menu-item-group__title) {
  color: #6f86ad !important;
  font-size: 12px;
  padding: 10px 16px 4px !important;
}
:deep(.el-sub-menu__title) { color: #b0c4e8; }
</style>
