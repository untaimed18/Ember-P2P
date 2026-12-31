<script lang="ts">
  // emberd's questions: where the desktop app would show a native dialog, the
  // server asks every open page and takes the first answer. A page closed
  // without answering, or no page open at all, counts as "no".
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { listen } from '@tauri-apps/api/event';
  import { RECONNECTED_EVENT } from '$lib/runtime/web/event';
  import ConfirmDialog from './ConfirmDialog.svelte';

  interface Question {
    id: number;
    title: string;
    message: string;
    ok: string;
    cancel: string;
    info: boolean;
    /** A web address going ahead opens: opened here, as the button is
     *  clicked, since a browser opens a tab only from a click. */
    opens?: string;
  }

  let questions = $state<Question[]>([]);
  const current = $derived(questions[0]);
  /** Questions emberd stopped waiting for, answered elsewhere or given up on. */
  const closed = new Set<number>();

  function settle(id: number) {
    questions = questions.filter((q) => q.id !== id);
  }

  function answer(accepted: boolean) {
    const question = current;
    if (!question) return;
    settle(question.id);
    if (accepted && question.opens && /^https?:\/\//i.test(question.opens)) {
      window.open(question.opens, '_blank', 'noopener,noreferrer');
    }
    void invoke('answer_confirm', { id: question.id, accepted }).catch((e) => {
      // Asked again rather than lost: emberd would otherwise wait minutes
      // for an answer and then take it as no. Unless it gave up meanwhile.
      console.error('Failed to answer emberd:', e);
      if (!closed.has(question.id)) questions = [question, ...questions];
    });
  }

  function ask(question: Question | null | undefined) {
    if (question && !closed.has(question.id) && !questions.some((q) => q.id === question.id)) {
      questions = [...questions, question].sort((a, b) => a.id - b.id);
    }
  }

  onMount(() => {
    const stops: Array<Promise<() => void>> = [
      listen<Question>('ember:confirm', (event) => ask(event.payload)),
      listen<number>('ember:confirm-closed', (event) => {
        closed.add(event.payload);
        while (closed.size > 500) {
          const oldest = closed.values().next().value;
          if (oldest === undefined) break;
          closed.delete(oldest);
        }
        settle(event.payload);
      }),
      listen(RECONNECTED_EVENT, () => readWaiting(true)),
    ];
    // Asked before this page was listening, as across a reload: emberd
    // still waits on them. Back after a gap without a reload, those closed
    // meanwhile go too.
    function readWaiting(replace: boolean) {
      void invoke<Question[]>('pending_confirms')
        .then((waiting) => {
          if (replace) questions = questions.filter((q) => waiting.some((w) => w.id === q.id));
          for (const question of waiting) ask(question);
        })
        .catch((e) => console.error('Failed to read emberd questions:', e));
    }
    void Promise.all(stops).then(() => readWaiting(false)).catch(() => {});
    return () => {
      for (const stop of stops) void stop.then((fn) => fn()).catch(() => {});
    };
  });
</script>

{#if current}
  {#key current.id}
    <!-- It can open under the hands of someone typing, for what somebody else
         did: no button has the focus, and no key says yes. -->
    <div class="server-question">
      <ConfirmDialog
        open
        title={current.title}
        message={current.message}
        confirmLabel={current.ok}
        cancelLabel={current.cancel}
        danger={!current.info}
        focusDialog
        confirmByKey={false}
        isolateMessage
        onconfirm={() => answer(true)}
        oncancel={() => answer(false)}
        ondismiss={() => answer(false)}
      />
    </div>
  {/key}
{/if}

<style>
  /* Over whatever window is open: emberd takes no answer as "no". */
  .server-question :global(.confirm-overlay) {
    z-index: 10010;
  }
</style>
