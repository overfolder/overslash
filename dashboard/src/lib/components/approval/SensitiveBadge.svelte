<script lang="ts">
	// Shown on an approval whose call is marked `x-overslash-sensitive` (the
	// `sensitive:true` tag the gateway mints). Orthogonal to RiskBadge: a read
	// can be low risk and still expose someone's private messages, which is
	// exactly why it reached a human.
</script>

<span
	class="badge"
	title="This action reads private data (messages, contacts, file contents). It asks a human even where reads are auto-approved."
>
	Sensitive
</span>

<style>
	.badge {
		display: inline-flex;
		align-items: center;
		padding: 2px 8px;
		border-radius: 9999px;
		font-size: 11px;
		font-weight: 500;
		line-height: 1.4;
		white-space: nowrap;
		background: var(--badge-bg-warning);
		color: var(--color-warning);
	}
</style>
