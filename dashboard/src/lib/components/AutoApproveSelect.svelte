<script lang="ts">
	import ToggleSwitch from '#lib/components/ToggleSwitch.svelte';

	// Auto-approval rides the same read < write < admin ladder as the grant's
	// access level, bounded by it — so the ceiling both gates the options and
	// decides how loud the warning needs to be. Rendering the out-of-range
	// rungs as disabled options (rather than hiding them) keeps the ladder
	// legible: you can see that `admin` exists and that this grant can't reach
	// it without raising Access first.
	export const LEVELS = ['none', 'read', 'write', 'admin'] as const;

	let {
		value,
		accessLevel,
		onchange,
		disabled = false,
		label = 'Auto-approve level',
		sensitive = false,
		onsensitivechange,
		sensitiveActions = []
	}: {
		value: string;
		/** The grant's access ceiling — levels above it can't be selected. */
		accessLevel: string;
		onchange: (next: string) => void;
		disabled?: boolean;
		label?: string;
		/** The grant's `auto_approve_sensitive`. */
		sensitive?: boolean;
		/** Renders the "Sensitive actions" toggle when given. */
		onsensitivechange?: (next: boolean) => void;
		/** This service's sensitive action keys, when known — named in the
		 *  toggle's hint so the admin sees what they are freeing. */
		sensitiveActions?: string[];
	} = $props();

	// Sensitivity is a second, orthogonal question: not "how far up the
	// ladder" but "does that include the actions marked as reading private
	// data". It only widens an existing auto-approval, so with `none` there
	// is nothing for it to widen and the toggle is disabled (and reads off,
	// which is what the server stores).
	const sensitiveLabelId = $props.id();
	let sensitiveHint = $derived(
		sensitiveActions.length > 0
			? `Sensitive here: ${sensitiveActions.join(', ')}`
			: 'Actions the template marks as reading private data — messages, contacts, file contents.'
	);

	const RANK: Record<string, number> = { none: 0, read: 1, write: 2, admin: 3 };

	function exceedsCeiling(level: string) {
		return (RANK[level] ?? 0) > (RANK[accessLevel] ?? 0);
	}

	// Unattended mutation is the thing worth flagging. Reads were always the
	// default, so they get no warning.
	let warning = $derived(
		value === 'admin'
			? 'Agents in this group run writes and deletes on this service with no approval prompt.'
			: value === 'write'
				? 'Agents in this group run writes on this service with no approval prompt.'
				: null
	);
</script>

<div class="auto-approve">
	<select
		class="level-select"
		{value}
		{disabled}
		aria-label={label}
		onchange={(e) => onchange((e.currentTarget as HTMLSelectElement).value)}
	>
		{#each LEVELS as level (level)}
			<option value={level} disabled={exceedsCeiling(level)}>{level}</option>
		{/each}
	</select>
	{#if warning}
		<p class="warn">{warning}</p>
	{/if}
	{#if onsensitivechange}
		<div class="sensitive" class:off={disabled || value === 'none'} title={sensitiveHint}>
			<ToggleSwitch
				size="sm"
				checked={sensitive && value !== 'none'}
				disabled={disabled || value === 'none'}
				labelledby={sensitiveLabelId}
				onchange={onsensitivechange}
			/>
			<span id={sensitiveLabelId}>Sensitive actions</span>
		</div>
		{#if sensitive && value !== 'none'}
			<p class="warn">
				Agents in this group read private data on this service with no approval prompt.
			</p>
		{/if}
	{/if}
</div>

<style>
	.auto-approve {
		display: flex;
		flex-direction: column;
		/* flex-start so the select sizes to its content and lines up with the
		   access-level select beside it, instead of stretching to fill the cell. */
		align-items: flex-start;
		gap: var(--space-1);
	}
	.level-select {
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--color-border);
		border-radius: var(--radius-md);
		font: var(--text-body);
		color: var(--color-text);
		background: var(--color-surface);
	}
	.level-select:disabled {
		opacity: 0.6;
		cursor: not-allowed;
	}
	.sensitive {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
		font: var(--text-body-sm);
		color: var(--color-text-secondary);
	}
	.sensitive.off {
		opacity: 0.6;
	}
	.warn {
		margin: 0;
		max-width: 34ch;
		font: var(--text-body-sm);
		color: var(--color-warning);
	}
</style>
