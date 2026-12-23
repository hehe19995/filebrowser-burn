<template>
  <div class="card floating" id="burn">
    <div class="card-title">
      <h2>{{ $t("buttons.burn") }}</h2>
    </div>

    <template v-if="!link">
      <div class="card-content">
        <p>{{ $t("settings.shareDuration") }}</p>
        <div class="input-group input">
          <vue-number-input
            center
            controls
            size="small"
            :max="2147483647"
            :min="0"
            @keyup.enter="submit"
            v-model="time"
            tabindex="1"
          />
          <select
            class="right"
            v-model="unit"
            :aria-label="$t('time.unit')"
            tabindex="2"
          >
            <option value="hours">{{ $t("time.hours") }}</option>
            <option value="days">{{ $t("time.days") }}</option>
          </select>
        </div>
        <p>{{ $t("prompts.burnHint") }}</p>
      </div>

      <div class="card-action">
        <button
          class="button button--flat button--grey"
          @click="closeHovers"
          :aria-label="$t('buttons.cancel')"
          :title="$t('buttons.cancel')"
          tabindex="5"
        >
          {{ $t("buttons.cancel") }}
        </button>
        <button
          id="focus-prompt"
          class="button button--flat button--blue"
          @click="submit"
          :aria-label="$t('buttons.burn')"
          :title="$t('buttons.burn')"
          tabindex="4"
        >
          {{ $t("buttons.burn") }}
        </button>
      </div>
    </template>

    <template v-else>
      <div class="card-content">
        <p>{{ $t("prompts.burnReady") }}</p>
        <input
          class="input input--block"
          type="text"
          readonly
          :value="link"
          @focus="selectInput"
          tabindex="1"
        />
      </div>

      <div class="card-action">
        <button
          class="button button--flat button--grey"
          @click="closeHovers"
          :aria-label="$t('buttons.close')"
          :title="$t('buttons.close')"
          tabindex="3"
        >
          {{ $t("buttons.close") }}
        </button>
        <button
          id="focus-prompt"
          class="button button--flat button--blue"
          @click="copyToClipboard(link)"
          :aria-label="$t('buttons.copyToClipboard')"
          :title="$t('buttons.copyToClipboard')"
          tabindex="2"
        >
          {{ $t("buttons.copyToClipboard") }}
        </button>
      </div>
    </template>
  </div>
</template>

<script>
import { mapActions, mapState } from "pinia";
import { useFileStore } from "@/stores/file";
import * as api from "@/api/index";
import { useLayoutStore } from "@/stores/layout";
import { copy } from "@/utils/clipboard";

export default {
  name: "burn",
  data: function () {
    return {
      time: 24,
      unit: "hours",
      link: "",
    };
  },
  inject: ["$showError", "$showSuccess"],
  computed: {
    ...mapState(useFileStore, [
      "req",
      "selected",
      "selectedCount",
      "isListing",
    ]),
    url() {
      if (!this.isListing) {
        return this.$route.path;
      }

      if (this.selectedCount === 0 || this.selectedCount > 1) {
        // This shouldn't happen.
        return;
      }

      return this.req.items[this.selected[0]].url;
    },
  },
  methods: {
    ...mapActions(useLayoutStore, ["closeHovers"]),
    selectInput: function (event) {
      if (event.target && event.target.select) event.target.select();
    },
    copyToClipboard: function (text) {
      copy({ text }).then(
        () => {
          this.$showSuccess(this.$t("success.linkCopied"));
        },
        () => {
          copy({ text }, { permission: true }).then(
            () => {
              this.$showSuccess(this.$t("success.linkCopied"));
            },
            (e) => {
              this.$showError(e);
            }
          );
        }
      );
    },
    submit: async function () {
      try {
        const multiplier = this.unit === "days" ? 86400 : 3600;
        const ttl = this.time > 0 ? this.time * multiplier : 0;
        const res = await api.burn.create(this.url, ttl);
        this.link = res.url;
        this.copyToClipboard(res.url);
      } catch (e) {
        this.$showError(e);
      }
    },
  },
};
</script>
