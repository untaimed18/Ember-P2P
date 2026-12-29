<script lang="ts" module>
  /** Until the restart that uses the new key, wherever this is shown. */
  let done = $state(false);
</script>

<script lang="ts">
  // The Secure Identification key could not be read at startup: what that
  // means, and a new key for those with no backup to restore.
  import * as m from '$lib/paraglide/messages';
  import { networkStats } from '$lib/stores/network';
  import { replaceUnreadableIdentityKey } from '$lib/api/security';
  import { translateError } from '$lib/i18n';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let confirmOpen = $state(false);
  let working = $state(false);
  let error = $state<string | null>(null);

  async function replaceKey() {
    if (working) return;
    working = true;
    error = null;
    try {
      await replaceUnreadableIdentityKey();
      done = true;
    } catch (e: unknown) {
      error = translateError(e, m.error_operation_failed());
    } finally {
      working = false;
    }
  }
</script>

{#if $networkStats.secident_status === 'broken'}
  {#if done}
    <div class="success-banner" role="status">
      <span>{m.secident_new_key_done()}</span>
    </div>
  {:else}
    <div class="error-banner" role="alert">
      <span>
        {m.secident_key_unreadable()}
        {#if error}<br /><strong>{error}</strong>{/if}
      </span>
      <button type="button" class="ghost" onclick={() => (confirmOpen = true)} aria-disabled={working}>
        {m.secident_new_key()}
      </button>
    </div>
  {/if}
{/if}

<ConfirmDialog
  bind:open={confirmOpen}
  title={m.secident_new_key_title()}
  message={m.secident_new_key_message()}
  confirmLabel={m.secident_new_key()}
  focusCancel={true}
  onconfirm={() => void replaceKey()}
/>
