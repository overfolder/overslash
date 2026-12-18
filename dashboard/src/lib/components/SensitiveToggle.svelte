<script lang="ts">
	import ToggleSwitch from '#lib/components/ToggleSwitch.svelte';

	// A grant's `auto_approve_sensitive`, in its own column next to the
	// auto-approve level. Sensitivity is orthogonal to the ladder: not "how far
	// up" but "does that include the actions marked as reading private data".
	// It only widens an existing auto-approval, so with level `none` there is
	// nothing to widen and the toggle is disabled and off (what the server
	// stores).
	let {
		checked,
		level,
		onchange,
		disabled = false,
		label = 'Sensitive actions',
		sensitiveActions = []
	}: {
		checked: boolean;
		/** The grant's `auto_approve_level`. */
		level: string;
		onchange: (next: boolean) => void;
		disabled?: boolean;
		/** Accessible name; the column header is the visible label. */
		label?: string;
		/** This service's sensitive action keys, when known — named in the
		 *  hover hint so the admin sees what they are freeing. */
		sensitiveActions?: string[];
	} = $props();

	let off = $derived(disabled || level === 'none');
	let on = $derived(checked && level !== 'none');
	let hint = $derived(
		level === 'none'
			? 'Set an auto-approve level first — this only widens an existing auto-approval.'
			: sensitiveActions.length > 0
				? `Also auto-approve sensitive actions: ${sensitiveActions.join(', ')}`
				: 'Also auto-approve actions the template marks as reading private data — messages, contacts, file contents.'
	);
</script>

<div class="sensitive" class:off title={hint}>
	<ToggleSwitch size="sm" checked={on} disabled={off} {label} {onchange} />
	{#if on}
		<p class="warn">Agents read private data on this service with no approval prompt.</p>
	{/if}
</div>

<style>
	.sensitive {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-1);
	}
	.sensitive.off {
		opacity: 0.6;
	}
	.warn {
		margin: 0;
		max-width: 26ch;
		font: var(--text-body-sm);
		color: var(--color-warning);
	}
</style>
