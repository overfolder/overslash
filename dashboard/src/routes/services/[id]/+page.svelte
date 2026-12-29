<script lang="ts">
	import { onDestroy } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { ApiError, apiErrorReason, session } from '#lib/session.ts';
	import {
		getService,
		getServiceActions,
		getTemplate,
		listConnections,
		listServiceGroups,
		initiateOAuth,
		resyncMcpService,
		updateService,
		setServiceStatus,
		deleteService,
		upgradeConnectionScopes,
		activateService,
		runActivate,
		runProbe
	} from '#lib/api/services.ts';
	import { groupsApi, type Group, type GroupGrantPick } from '#lib/api/groups.ts';
	import GroupGrantPicker from '#lib/components/groups/GroupGrantPicker.svelte';
	import type {
		ActionPagination,
		ActionSummary,
		AuthMode,
		ConnectionSummary,
		Identity,
		SecretSummary,
		SecretSlot,
		ServiceAuth,
		ServiceGroupRef,
		ServiceInstanceDetail,
		ServiceStatus,
		ServiceTestResponse,
		SubactionSummary,
		TemplateDetail
	} from '#lib/types.ts';
	import { listSecrets } from '#lib/api/secrets.ts';
	import { bindingToWire, secretPathLabel } from '#lib/secretPath.ts';
	import ServiceIcon from '#lib/components/ServiceIcon.svelte';
	import StatusBadge from '#lib/components/services/StatusBadge.svelte';
	import TestResult from '#lib/components/services/TestResult.svelte';
	import ConnectionAvatar from '#lib/components/connections/ConnectionAvatar.svelte';
	import ConfirmDialog from '#lib/components/services/ConfirmDialog.svelte';
	import SecretNamePicker from '#lib/components/SecretNamePicker.svelte';
	import ServiceCredentials from '#lib/components/ServiceCredentials.svelte';
	import ServiceInstanceConfig from '#lib/components/ServiceInstanceConfig.svelte';
	import { cleanServiceMap } from '#lib/service-maps.ts';
	import ToggleSwitch from '#lib/components/ToggleSwitch.svelte';
	import AutoApproveSelect from '#lib/components/AutoApproveSelect.svelte';
	import SensitiveToggle from '#lib/components/SensitiveToggle.svelte';
	import { resolveOwner, ownerLabel, ownerTitle } from '#lib/ownerLabel.ts';
	import { probeRejected } from '#lib/public-request.ts';
	import { failureKind } from '#lib/setup-outcome.ts';
	import { connectViaPopup, OAuthFlowFailedError, PopupBlockedError } from '#lib/oauth-connect.ts';
	import ServiceEndpointField from '#lib/components/services/ServiceEndpointField.svelte';
	import MoreOptions from '#lib/components/services/MoreOptions.svelte';
	import {
		endpointIsMain,
		endpointRequired,
		splitParams,
		type EndpointFacts
	} from '#lib/instance-fields.ts';


	const id = $derived(page.params.id ?? '');
	const isAdmin = $derived((page as any).data?.user?.is_org_admin === true);
	const currentUserId = $derived((page as any).data?.user?.identity_id as string | undefined);
	const allowedDomains = $derived(((page as any).data?.allowedDomains ?? []) as string[]);

	let svc = $state<ServiceInstanceDetail | null>(null);
	let template = $state<TemplateDetail | null>(null);
	let actions = $state<ActionSummary[]>([]);
	// A callable variant is listed once, under its parent, rather than again as
	// a row of its own that would read as a second upstream tool.
	const topLevelActions = $derived(actions.filter((a) => !a.subaction_of));
	// Named in the grant editor's "Sensitive actions" toggle hint.
	const sensitiveActionKeys = $derived(
		actions.filter((a) => a.sensitive).map((a) => a.mcp_tool ?? a.key)
	);
	const SENSITIVE_TITLE =
		'Reads private data. Asks a human even where reads are auto-approved, unless the grant also includes sensitive actions.';

	function classifiedTitle(parent: ActionSummary, v: SubactionSummary): string {
		return `Calls to ${parent.key} are matched against this variant. A matching call is described, risk-rated and permission-keyed as ${parent.key}/${v.key}; a rule on ${parent.key} still covers it.`;
	}

	function callableTitle(parent: ActionSummary, v: SubactionSummary): string {
		return `${classifiedTitle(parent, v)} Agents can also call ${v.key} directly with a narrower argument shape, which is rewritten into a ${parent.key} call.`;
	}
	let connections = $state<ConnectionSummary[]>([]);
	let identities = $state<Identity[]>([]);
	let serviceGroups = $state<ServiceGroupRef[]>([]);
	let allGroups = $state<Group[]>([]);
	let loading = $state(true);
	let error = $state<string | null>(null);

	let editName = $state('');
	let editConnection = $state('');
	let editSecret = $state('');
	// Per-scheme secret bindings, keyed by the template's securityScheme keys
	// ("gateway", "mailbox"). Seeded from svc.credentials with the legacy
	// scalar secret_name mapped into its instance-source slot for display.
	let editCredentials = $state<Record<string, string>>({});
	// Bindings are secret paths (`#lib/secretPath`). The form shows each one's
	// short label; these remember the label it was seeded with and the stored
	// canonical path, so an untouched field saves back verbatim — keeping a
	// shared service bound to another admin's secret when someone edits it.
	let seededCredLabels: Record<string, string> = {};
	let storedCredentials: Record<string, string> = {};
	let seededSecretLabel = '';
	let editConfig = $state<Record<string, string>>({});
	let editUrl = $state('');
	let editUseDefaultConnection = $state(true);
	let availableSecrets = $state<SecretSummary[]>([]);
	let secretsLoading = $state(false);
	let secretsLoaded = false;
	let saving = $state(false);
	let connecting = $state(false);
	let connectingAnother = $state(false);
	let reconnectAbort: AbortController | null = null;
	let resyncing = $state(false);
	let resyncError = $state<string | null>(null);
	let testing = $state(false);
	let testResult = $state<ServiceTestResponse | null>(null);

	/// Run the template's declared credential probe against this instance.
	/**
	 * Check the credentials, and — only where that is the question being asked
	 * — finish setting the instance up.
	 *
	 * One button, two endpoints, chosen by status. A service awaiting setup is
	 * asking "does this work, and can I go live"; a live one is asking "are
	 * these credentials still good", which must not write. And an *archived*
	 * one has to go through `/test`: `/activate` refuses an archived instance
	 * outright, because a green credential silently resurrecting a service
	 * somebody retired is not a thing a diagnostic should be able to do.
	 */
	/** "Activate anyway": go live on a red verdict, with no probe run. */
	async function forceActivate() {
		if (!svc) return;
		testing = true;
		try {
			const res = await activateService(svc.id, { force: true });
			svc = { ...svc, status: res.status };
		} catch (e) {
			error = e instanceof ApiError ? `Could not activate (${e.status})` : 'Could not activate';
		} finally {
			testing = false;
		}
	}

	/**
	 * Switch which credential kind this instance authenticates with.
	 *
	 * Its own action rather than part of the general save, because a switch has
	 * consequences the other fields do not: the server drops the instance back
	 * to `pending_setup` and mints a fresh handshake for the new mode, so the
	 * user has something to do next. Nothing is destroyed — the mode they are
	 * leaving keeps its credential, so switching back needs no re-entry.
	 */
	async function switchAuthMode(key: string) {
		if (!svc || key === (activeMode?.key ?? '')) return;
		switchingMode = true;
		error = null;
		modeSetupUrl = null;
		try {
			const updated = await updateService(svc.id, { auth_mode: key });
			svc = updated;
			editCredentials = seedCredentials(template, updated);

			if (updated.connect?.auth_url) {
				const controller = new AbortController();
				try {
					await connectViaPopup({
						authUrl: updated.connect.auth_url,
						flowId: updated.connect.flow_id,
						signal: controller.signal,
						onPoll: (rows) => (connections = rows)
					});
					svc = await getService(svc.id);
				} catch (e) {
					if (e instanceof PopupBlockedError) {
						error = e.message;
					} else {
						throw e;
					}
				}
			} else if (updated.setup) {
				// The value is pasted on a page we never see, so all this
				// surface can do is hand over the link. Prefer the shortened
				// form — it is the one that survives a chat message.
				modeSetupUrl = updated.setup.short_url ?? updated.setup.setup_url;
			}
		} catch (e) {
			error =
				e instanceof ApiError ? `Could not switch auth method (${e.status})` : 'Could not switch auth method';
		} finally {
			switchingMode = false;
		}
	}

	async function runTest() {
		if (!svc) return;
		testing = true;
		testResult = null;
		try {
			if (svc.status === 'pending_setup') {
				const res = await runActivate(svc.id);
				testResult = res.verdict ?? null;
				svc = { ...svc, status: res.status };
			} else {
				testResult = await runProbe(svc.id);
			}
		} finally {
			testing = false;
		}
	}

	function isNeedsAuth(e: unknown): boolean {
		return (
			e instanceof ApiError &&
			e.status === 401 &&
			!!e.body &&
			typeof e.body === 'object' &&
			(e.body as { error?: unknown }).error === 'needs_authentication'
		);
	}

	async function doResync() {
		if (!svc) return;
		await resyncMcpService(svc.id);
		// Refresh actions + the instance itself to reflect the resync: actions
		// come from the instance id (not name/key) so user-shadows-org can't
		// surface a different instance's actions, and `svc.discovered_at`
		// drives the "last resync" line.
		actions = await getServiceActions(svc.id);
		svc = await getService(svc.id);
	}

	async function resyncMcpTools() {
		if (!svc) return;
		resyncing = true;
		resyncError = null;
		try {
			await doResync();
		} catch (e) {
			// OAuth instance with no/expired connection: drive the same connect
			// popup the reconnect button uses, then retry the resync once.
			if (isNeedsAuth(e) && oauthProvider) {
				await reconnect();
				if (error) {
					resyncError = error;
					error = null;
					return;
				}
				try {
					await doResync();
				} catch (e2) {
					resyncError = (e2 instanceof ApiError ? apiErrorReason(e2) : null) ?? String(e2);
				}
			} else {
				resyncError = (e instanceof ApiError ? apiErrorReason(e) : null) ?? String(e);
			}
		} finally {
			resyncing = false;
		}
	}
	let loadAbort: AbortController | null = null;
	let destroyed = false;
	let confirmDelete = $state(false);
	// When the service is bound to a connection, offer to preserve it. Default
	// off → the backend cleans up the connection if nothing else uses it.
	let keepConnection = $state(false);
	type Tab = 'overview' | 'credentials' | 'actions';
	/// One sentence for the "pages" pill, written from what the action declares
	/// rather than from a template. The page size is the number a caller gets by
	/// saying nothing, which is the fact worth surfacing: it is why this action
	/// cannot return ten thousand rows into somebody's context.
	function paginationTitle(p: ActionPagination): string {
		const parts: string[] = [];
		if (p.page_size_param) {
			const bound = p.page_size_default
				? `${p.page_size_param} defaults to ${p.page_size_default}`
				: `bounded by ${p.page_size_param}`;
			parts.push(p.page_size_max ? `${bound} (max ${p.page_size_max})` : bound);
		}
		// Two independent facts on a `link` style, so two independent reads:
		// `next_from` says where the upstream puts the next URL, `next_param`
		// says which key the caller forwards out of it. Either can be absent.
		if (p.style === 'link') {
			parts.push(
				p.next_from
					? 'the next page arrives as a URL in the response body'
					: 'the next page arrives as a Link header'
			);
			if (p.next_param) parts.push(`follow it with ${p.next_param}`);
		} else {
			parts.push(p.next_param ? `follow it with ${p.next_param}` : `paged by ${p.style}`);
		}
		return `This action returns one page at a time — ${parts.join(', ')}. A call's result carries _pagination.next with the arguments for the page after it.`;
	}

	const TABS: Tab[] = ['overview', 'credentials', 'actions'];

	// `?tab=` deep-link. The API's `needs_authentication` envelope hands agents a
	// `hint_url` pointing straight at the credentials form of the instance that
	// isn't configured, so the tab has to be addressable — landing on Overview
	// and making the user hunt for it would defeat the hint.
	function tabFromUrl(): Tab {
		const t = page.url.searchParams.get('tab');
		return TABS.includes(t as Tab) ? (t as Tab) : 'overview';
	}

	let activeTab = $state<Tab>(tabFromUrl());

	function selectTab(t: Tab) {
		activeTab = t;
		// Keep the URL in step so the tab survives a reload and stays shareable.
		// replaceState: a tab switch isn't a navigation worth a back-button entry.
		const url = new URL(page.url.href);
		if (t === 'overview') url.searchParams.delete('tab');
		else url.searchParams.set('tab', t);
		goto(url, { replace: true, reset: false });
	}

	// Group-assignment form state
	let savingGroup = $state(false);
	// Auth-mode switching
	let switchingMode = $state(false);
	/** Setup link minted by the last switch into a secret-backed mode. */
	let modeSetupUrl = $state<string | null>(null);

	// The alternative credential kinds the template accepts, and the one this
	// instance actually uses. Everything below reads the template *through*
	// this: a template offering OAuth or a token always "has OAuth" when read
	// whole, which would hide the token field on an instance that authenticates
	// with a token.
	const modes = $derived((template?.auth_modes ?? []) as AuthMode[]);
	const hasModeChoice = $derived(modes.length > 1);
	const activeMode = $derived(
		modes.find((m) => m.key === svc?.auth_mode) ?? modes.find((m) => m.default) ?? modes[0]
	);
	const modeAuth = $derived.by(() => {
		const all = (template?.auth ?? []) as any[];
		const schemes = activeMode?.schemes;
		if (!schemes) return all;
		return all.filter((a) => schemes.includes(a?.scheme ?? ''));
	});
	const oauthAuth = $derived(modeAuth.find((a: any) => a?.type === 'oauth') as any);
	const isMcp = $derived(template?.runtime === 'mcp');
	// MCP-runtime templates with `auth.kind: oauth` (D24) resolve through the
	// same provider connection as HTTP OAuth, so they reuse the whole connect
	// surface. `oauthProvider`/`oauthScopes` unify both sources.
	const mcpOAuthProvider = $derived(
		isMcp && template?.mcp?.auth_kind === 'oauth' ? template?.mcp?.provider : undefined
	);
	const oauthProvider = $derived<string | undefined>(oauthAuth?.provider ?? mcpOAuthProvider);
	// MCP-oauth scopes live on the mcp block; without them the connect flow would
	// request nothing and mint a token missing every permission.
	const oauthScopes = $derived<string[]>(oauthAuth?.scopes ?? template?.mcp?.scopes ?? []);
	const usesOAuth = $derived(!!oauthProvider);
	// Every credential slot the template declares — one picker each, bound
	// independently via `credentials[slot]`. A template may declare several
	// (email's org-wide `gateway` key plus the per-instance mailbox username
	// and password its header joins).
	const secretSlots = $derived.by(() => {
		const all = (template?.secrets ?? []) as SecretSlot[];
		const schemes = activeMode?.schemes;
		if (!schemes || !hasModeChoice) return all;
		// A slot belongs to the mode whose scheme reads it. `slots` is the
		// authoritative list; a scheme declaring none reads the slot named
		// after itself (the implicit-slot rule).
		const keys = new Set<string>();
		for (const a of modeAuth as any[]) {
			if (a?.type !== 'secret') continue;
			const read: string[] = a.slots?.length ? a.slots : [a.scheme];
			for (const k of read) keys.add(k);
		}
		return all.filter((slot) => keys.has(slot.key));
	});
	// Org-vault defaults a personal service sends — which stay behind if the
	// endpoint is moved (see ServiceEndpointField).
	const orgSecrets = $derived(
		svc?.owner_identity_id
			? secretSlots
					.filter((slot) => slot.source === 'org' && slot.default_secret_name)
					.map((slot) => slot.default_secret_name as string)
			: []
	);
	const usesSecret = $derived(
		secretSlots.length > 0 || modeAuth.some((a: any) => a?.type === 'secret')
	);
	// An API from before credential slots sends no `secrets` — fall back to the
	// legacy single scalar field in that case.
	const schemeKeyed = $derived(usesSecret && secretSlots.length > 0);
	const isSystem = $derived(!!svc?.is_system);
	// Optional per-instance credentials an MCP template sends in their own
	// header (the Telegram gateway's 2FA password), bound via `credentials`
	// next to — never instead of — the bearer's scalar `secret_name`.
	const mcpHeaderSlots = $derived(
		isMcp ? ((template?.mcp?.header_secrets ?? []) as SecretSlot[]) : []
	);
	// Non-secret per-instance values the template lets an org pin (e.g. the
	// mailbox gateway's IMAP/SMTP endpoint). System services are not editable.
	const hasInstanceConfig = $derived(
		!isSystem && (template?.instance_config_params ?? []).length > 0
	);
	// An org layer's default endpoint, shown as the placeholder so leaving the
	// field blank visibly means "inherit the org's deployment".
	const inheritedUrl = $derived(template?.instance_defaults?.url
	);
	// Every endpoint and config pin is overridable; the ones an instance needs
	// or the template promotes sit up front, the rest behind "Show more
	// options". Same split as the create form (`#lib/instance-fields`).
	const endpoint = $derived<EndpointFacts>({
		configurable: template?.configurable_url === true && !isSystem,
		defaultUrl: template?.default_url,
		inheritedUrl,
		promoted: template?.url_promoted === true
	});
	const editUrlRequired = $derived(endpointRequired(endpoint));
	const urlInMain = $derived(endpointIsMain(endpoint));
	const configSplit = $derived(
		splitParams(
			hasInstanceConfig ? (template?.instance_config_params ?? []) : [],
			template?.instance_defaults?.config
		)
	);
	const moreOptionsCount = $derived(
		(endpoint.configurable && !urlInMain ? 1 : 0) + configSplit.more.length
	);
	let showMoreOptions = $state(false);
	const identityById = $derived(new Map(identities.map((i) => [i.id, i])));
	// Same labelling as the services list an admin arrives from: a user owner is
	// named by their (domain-stripped) email, an agent by its name.
	const ownerScope = $derived(
		resolveOwner(svc?.owner_identity_id, identityById, currentUserId, allowedDomains)
	);
	const ownerDisplay = $derived(svc ? ownerLabel(ownerScope) : '');
	const assignedGroupIds = $derived(new Set(serviceGroups.map((g) => g.group_id)));
	// Filter out Myself groups for the "add a group" picker — Myself grants are
	// auto-managed and only ever target their owner's services. Surfacing them
	// in a generic picker would let an admin try to grant alice's service to
	// bob's Myself, which the API rejects with the self-group guard.
	const unassignedGroups = $derived(
		allGroups
			.filter((g) => !assignedGroupIds.has(g.id))
			.filter((g) => g.system_kind !== 'self')
	);
	// The owner's own Myself group, if it has a grant on this service. The
	// owner can manage this grant inline even when they aren't an org admin.
	function isOwnerOfGrant(g: ServiceGroupRef): boolean {
		const grp = allGroups.find((x) => x.id === g.group_id);
		return (
			!!grp &&
			grp.system_kind === 'self' &&
			!!currentUserId &&
			grp.owner_identity_id === currentUserId
		);
	}
	function canRemoveGrant(g: ServiceGroupRef): boolean {
		// Owner manages their own Myself grant; org admins manage everything
		// else (excluding system services where the table is read-only).
		if (isSystem) return false;
		if (isOwnerOfGrant(g)) return true;
		return isAdmin;
	}
	const ownerSelfGroup = $derived(
		currentUserId && svc?.owner_identity_id === currentUserId
			? allGroups.find(
					(g) => g.system_kind === 'self' && g.owner_identity_id === currentUserId
				)
			: undefined
	);
	const ownerSelfGrantMissing = $derived(
		!!ownerSelfGroup && !assignedGroupIds.has(ownerSelfGroup.id)
	);
	let restoringSelf = $state(false);
	let restoreAbort: AbortController | null = null;
	async function restoreSelfGrant() {
		if (!ownerSelfGroup || !svc) return;
		restoreAbort?.abort();
		const ctrl = new AbortController();
		restoreAbort = ctrl;
		restoringSelf = true;
		error = null;
		try {
			await groupsApi.addGrant(ownerSelfGroup.id, {
				service_instance_id: svc.id,
				access_level: 'admin',
				auto_approve_level: 'read'
			});
			const fresh = await listServiceGroups(svc.id, ctrl.signal);
			if (ctrl.signal.aborted || destroyed) return;
			serviceGroups = fresh;
		} catch (e) {
			if (ctrl.signal.aborted || destroyed) return;
			error = e instanceof ApiError ? e.message : String(e);
		} finally {
			if (restoreAbort === ctrl) restoreAbort = null;
			if (!ctrl.signal.aborted && !destroyed) restoringSelf = false;
		}
	}
	const matchingConnections = $derived(
		oauthProvider ? connections.filter((c) => c.provider_key === oauthProvider) : connections
	);
	const currentConnection = $derived.by(() => {
		const cid = svc?.connection_id;
		return cid ? (connections.find((c) => c.id === cid) ?? null) : null;
	});
	// The connection calls through this service authenticate with: its pin,
	// else (unless it opted out) the provider's default. Reconnect
	// re-authorizes this one in place.
	// Connections belong to the service's owner (D22): an admin viewing
	// someone else's service can neither re-authorize their connection
	// (`upgrade_scopes` is owner-only) nor bind one of their own to it.
	const ownedByOther = $derived(
		!!svc?.owner_identity_id && !!currentUserId && svc.owner_identity_id !== currentUserId
	);
	const reauthTarget = $derived.by(() => {
		if (ownedByOther) return null;
		if (currentConnection) return currentConnection;
		if (!svc?.use_default_connection) return null;
		return matchingConnections.find((c) => c.is_default) ?? null;
	});

	function connectionLabel(c: ConnectionSummary): string {
		if (c.account_email) return c.account_email;
		return `Unlabeled (${c.id.slice(0, 8)}…)`;
	}

	// The template's superset scopes — what it *might* want at full power.
	// If the connection's granted scopes don't cover this set, the dashboard
	// prompts for an incremental upgrade.
	const templateScopes = $derived<string[]>(oauthScopes);
	const missingScopes = $derived.by<string[]>(() => {
		if (!currentConnection || templateScopes.length === 0) return [];
		// A GitHub App ignores `scope` and its token comes back with an empty
		// scope list: access is the app's permissions on its installations, so
		// there is nothing an upgrade could add. A classic OAuth App always
		// echoes what it granted, so a non-empty list is still compared.
		if (oauthProvider === 'github' && currentConnection.scopes.length === 0) return [];
		const granted = new Set(currentConnection.scopes);
		return templateScopes.filter((s: string) => !granted.has(s));
	});
	let upgrading = $state(false);
	let upgradeAbort: AbortController | null = null;

	// Build the editable per-slot map: one entry per credential slot, seeded
	// from svc.credentials. A legacy row (empty map, scalar secret_name set)
	// shows its scalar in the sole instance-source slot so nothing looks
	// unbound that isn't — and only when there IS a sole slot, since the
	// scalar never stood for one half of a composed credential.
	function seedCredentials(
		tpl: TemplateDetail | null,
		s: ServiceInstanceDetail
	): Record<string, string> {
		const slots = ((tpl?.secrets ?? []) as SecretSlot[]).filter((sl) => !!sl.key);
		const map: Record<string, string> = {};
		for (const sl of slots) map[sl.key] = s.credentials?.[sl.key] ?? '';
		// MCP header credentials: seeded like any slot, but never the alias of
		// the scalar (which is the bearer there), so not in `slots` below.
		for (const sl of (tpl?.mcp?.header_secrets ?? []) as SecretSlot[]) {
			if (sl.key) map[sl.key] = s.credentials?.[sl.key] ?? '';
		}
		const instanceSlots = slots.filter((sl) => (sl.source ?? 'instance') === 'instance');
		if (instanceSlots.length === 1 && !map[instanceSlots[0].key] && s.secret_name) {
			map[instanceSlots[0].key] = s.secret_name;
		}
		storedCredentials = map;
		const labels: Record<string, string> = {};
		for (const [k, v] of Object.entries(map)) labels[k] = pathLabel(v, s);
		seededCredLabels = labels;
		return { ...labels };
	}

	// The vault a bare name lands in: the service owner's, or — on an
	// org-level service — the editor's own.
	function homeVault(s: ServiceInstanceDetail | null): string | undefined {
		return s?.owner_identity_id ?? currentUserId;
	}

	function pathLabel(raw: string, s: ServiceInstanceDetail): string {
		return secretPathLabel(raw, homeVault(s), identityById, allowedDomains);
	}

	function seedSecret(s: ServiceInstanceDetail): string {
		seededSecretLabel = pathLabel(s.secret_name ?? '', s);
		return seededSecretLabel;
	}

	function credentialsToWire(shown: Record<string, string>): Record<string, string> {
		const out: Record<string, string> = {};
		for (const [k, v] of Object.entries(shown)) {
			out[k] = bindingToWire(v, seededCredLabels[k] ?? '', storedCredentials[k] ?? '');
		}
		return out;
	}

	// Seed one entry per instance-pinnable param with the instance's stored
	// value, so the form shows what is actually pinned rather than a blank.
	function seedConfig(
		tpl: TemplateDetail | null,
		s: ServiceInstanceDetail
	): Record<string, string> {
		const map: Record<string, string> = {};
		for (const p of tpl?.instance_config_params ?? []) {
			map[p.name] = s.config?.[p.name] ?? '';
		}
		return map;
	}


	async function load() {
		// Cancel any in-flight load from a previous service navigation so
		// stale responses can't clobber the newly-loaded state.
		loadAbort?.abort();
		const ctrl = new AbortController();
		loadAbort = ctrl;
		// Reset per-service UI state when navigating between detail pages.
		reconnectAbort?.abort();
		reconnectAbort = null;
		connecting = false;
		// Not an unconditional 'overview': this also runs on first load, and a
		// `?tab=credentials` deep-link has to survive it.
		activeTab = tabFromUrl();
		loading = true;
		error = null;
		try {
			const fresh = await getService(id, ctrl.signal);
			if (ctrl.signal.aborted) return;
			svc = fresh;
			editName = fresh.name;
			editConnection = fresh.connection_id ?? '';
			editUrl = fresh.url ?? '';
			editUseDefaultConnection = fresh.use_default_connection;
			const [tpl, acts, conns, ids, sGroups, gs] = await Promise.all([
				getTemplate(fresh.template_key, ctrl.signal).catch(() => null),
				// Use svc.id (not name) so user-shadows-org can't return actions
				// from a same-named user instance.
				getServiceActions(fresh.id, ctrl.signal).catch(() => [] as ActionSummary[]),
				// Scope to the service owner so an admin viewing another user's
				// service sees that user's (bindable) connections, not their own.
				listConnections(
					{ ownerIdentityId: fresh.owner_identity_id },
					ctrl.signal
				).catch(() => [] as ConnectionSummary[]),
				session
					.get<Identity[]>('/v1/identities', ctrl.signal)
					.catch(() => [] as Identity[]),
				listServiceGroups(fresh.id, ctrl.signal).catch(() => [] as ServiceGroupRef[]),
				// Include Myself groups so the owner can see and manage their
				// auto-created `system_kind = 'self'` grant inline. The default
				// listing hides them — see groupsApi.list — so we use the
				// explicit variant here.
				groupsApi.listIncludingSelf(ctrl.signal).catch(() => [] as Group[])
			]);
			if (ctrl.signal.aborted) return;
			template = tpl;
			// Identities first: the binding labels resolve owners through them.
			identities = ids;
			editCredentials = seedCredentials(tpl, fresh);
			editSecret = seedSecret(fresh);
			editConfig = seedConfig(tpl, fresh);
			// An override hidden behind a collapsed disclosure would read as
			// "using the default" — open it whenever one is already set.
			showMoreOptions =
				(!!fresh.url && !(tpl?.url_promoted ?? false)) ||
				splitParams(tpl?.instance_config_params ?? [], tpl?.instance_defaults?.config).more.some(
					(p) => !!fresh.config?.[p.name]
				);
			actions = acts;
			connections = conns;
			identities = ids;
			serviceGroups = sGroups;
			allGroups = gs;
		} catch (e) {
			if (ctrl.signal.aborted) return;
			error = e instanceof ApiError ? `Failed to load service (${e.status})` : 'Failed to load service';
		} finally {
			if (loadAbort === ctrl) loadAbort = null;
			if (!ctrl.signal.aborted) loading = false;
		}
	}

	async function save() {
		if (!svc) return;
		const trimmedName = editName.trim();
		if (!trimmedName) {
			error = 'Name cannot be empty.';
			return;
		}
		editName = trimmedName;
		saving = true;
		error = null;
		try {
			// Per-scheme bindings ride the `credentials` map (the server mirrors
			// the legacy scalar). The scalar `secret_name` is only sent on the
			// paths that still edit it directly — MCP bearer, or a secret
			// template from an API without scheme keys — never alongside the
			// map, so the two can't conflict.
			const sendCredentials =
				((schemeKeyed && !usesOAuth) || mcpHeaderSlots.length > 0) && !isSystem;
			const updated = await updateService(svc.id, {
				name: trimmedName !== svc.name ? trimmedName : undefined,
				connection_id:
					editConnection !== (svc.connection_id ?? '')
						? editConnection || null
						: undefined,
				credentials: sendCredentials
					? cleanServiceMap(credentialsToWire(editCredentials))
					: undefined,
				config: hasInstanceConfig ? cleanServiceMap(editConfig) : undefined,
				// On an MCP template the scalar is the bearer: it is edited
				// alongside the header credentials, not replaced by them.
				secret_name:
					(!sendCredentials || isMcp) && editSecret !== seededSecretLabel
						? editSecret || null
						: undefined,
				url:
					editUrl !== (svc.url ?? '') ? editUrl.trim() || null : undefined,
				use_default_connection:
					editUseDefaultConnection !== svc.use_default_connection
						? editUseDefaultConnection
						: undefined
			});
			svc = updated;
			editCredentials = seedCredentials(template, updated);
			editSecret = seedSecret(updated);
			editConfig = seedConfig(template, updated);
		} catch (e) {
			// The server's reason, not just its status: a refused endpoint (plain
			// http://, a malformed URL) says what to change, and "Save failed
			// (400)" does not.
			error =
				e instanceof ApiError
					? `Save failed (${e.status})${apiErrorReason(e) ? `: ${apiErrorReason(e)}` : ''}`
					: 'Save failed';
		} finally {
			saving = false;
		}
	}

	async function changeStatus(next: ServiceStatus) {
		if (!svc) return;
		try {
			svc = await setServiceStatus(svc.id, next);
		} catch (e) {
			error = e instanceof ApiError ? `Status change failed (${e.status})` : 'Status change failed';
		}
	}

	/**
	 * Re-authorize the connection this service uses, in place: the row keeps
	 * its id, so this binding and every other service on it survive, and the
	 * template's scopes are added to what it already has. With no connection
	 * yet, connect one instead and let the callback bind it here.
	 */
	function reconnect() {
		return runConnect(reauthTarget, false);
	}

	/** Link a different account and bind it to this service. */
	function connectAnother() {
		return runConnect(null, true);
	}

	async function runConnect(target: ConnectionSummary | null, another: boolean) {
		if (!oauthProvider || !svc) return;
		if (ownedByOther) {
			error = 'Only the owner of this service can connect or reconnect it.';
			return;
		}
		// Cancel any prior in-flight polling loop.
		reconnectAbort?.abort();
		const ctrl = new AbortController();
		reconnectAbort = ctrl;
		connecting = true;
		connectingAnother = another;
		error = null;
		try {
			// The upgrade response names its flow `state`; initiate calls it
			// `flow_id`. Same opaque id either way.
			const flow = target
				? await upgradeConnectionScopes(target.id, oauthScopes, ctrl.signal).then((r) => ({
						authUrl: r.auth_url,
						flowId: r.state
					}))
				: await initiateOAuth(
						{ provider: oauthProvider, scopes: oauthScopes, pin_service_ids: [svc.id] },
						ctrl.signal
					).then((r) => ({ authUrl: r.auth_url, flowId: r.flow_id }));
			if (ctrl.signal.aborted) return;
			let landed: ConnectionSummary | null;
			try {
				landed = await connectViaPopup({
					...flow,
					signal: ctrl.signal,
					ownerIdentityId: svc.owner_identity_id ?? undefined,
					onPoll: (rows) => (connections = rows)
				});
			} catch (e) {
				if (e instanceof PopupBlockedError || e instanceof OAuthFlowFailedError) {
					error = e.message;
					return;
				}
				throw e;
			}
			if (ctrl.signal.aborted) return;
			if (!landed) {
				error = 'OAuth did not complete in time.';
				return;
			}
			// The callback already bound the connection — reload rather than
			// leave a pick that only takes effect on Save.
			svc = await getService(svc.id);
			editConnection = svc.connection_id ?? '';
		} catch (e) {
			if (ctrl.signal.aborted) return;
			error = e instanceof ApiError ? `OAuth failed (${e.status})` : 'OAuth failed';
		} finally {
			// Same pattern as services/new: clear connecting on the abort path
			// too, but only if we're still the active controller.
			if (reconnectAbort === ctrl) {
				reconnectAbort = null;
				connecting = false;
			}
		}
	}

	async function startScopeUpgrade() {
		if (!currentConnection || missingScopes.length === 0) return;
		// Snapshot the id once so the polling loop stays stable even if the
		// user navigates and `currentConnection` re-derives to null mid-flight.
		const connectionIdAtStart = currentConnection.id;
		upgradeAbort?.abort();
		const ctrl = new AbortController();
		upgradeAbort = ctrl;
		upgrading = true;
		error = null;
		try {
			const beforeScopes = new Set(currentConnection.scopes);
			const resp = await upgradeConnectionScopes(
				connectionIdAtStart,
				missingScopes,
				ctrl.signal
			);
			if (ctrl.signal.aborted) return;
			const popup = window.open(resp.auth_url, 'oss_oauth_upgrade', 'width=520,height=680');
			// `auth_url` is the Overslash-gated `/connect-authorize?id=…` page —
			// the popup hits that first, then the gate redirects to the
			// upstream provider after the session check.
			if (!popup) {
				error = 'Pop-up blocked. Allow pop-ups and try again.';
				return;
			}
			const deadline = Date.now() + 90_000;
			while (Date.now() < deadline) {
				if (ctrl.signal.aborted) {
					try { popup.close(); } catch { /* ignore */ }
					return;
				}
				await new Promise((r) => setTimeout(r, 1500));
				if (ctrl.signal.aborted) return;
				try {
					connections = await listConnections(
							{ ownerIdentityId: svc?.owner_identity_id },
							ctrl.signal
						);
				} catch {
					if (ctrl.signal.aborted) return;
				}
				const updated = connections.find((c) => c.id === connectionIdAtStart);
				if (updated && updated.scopes.some((s) => !beforeScopes.has(s))) {
					try { popup.close(); } catch { /* ignore */ }
					return;
				}
				if (popup.closed) break;
			}
			if (!ctrl.signal.aborted) {
				error = 'Scope upgrade did not complete in time.';
			}
		} catch (e) {
			if (ctrl.signal.aborted) return;
			error = e instanceof ApiError ? `Upgrade failed (${e.status})` : 'Upgrade failed';
		} finally {
			if (upgradeAbort === ctrl) {
				upgradeAbort = null;
				upgrading = false;
			}
		}
	}

	async function doDelete() {
		if (!svc) return;
		confirmDelete = false;
		try {
			await deleteService(svc.id, { keepConnection });
			await goto('/services');
		} catch (e) {
			if (e instanceof ApiError && e.status === 403) {
				error =
					apiErrorReason(e) ??
					'You do not have permission to delete this service — admin access required.';
			} else {
				error = e instanceof ApiError ? `Delete failed (${e.status})` : 'Delete failed';
			}
		}
	}

	async function addGroupGrant(pick: GroupGrantPick) {
		if (!svc) return;
		const ctrl = new AbortController();
		savingGroup = true;
		error = null;
		try {
			await groupsApi.addGrant(pick.group_id, {
				service_instance_id: svc.id,
				access_level: pick.access_level,
				auto_approve_level: pick.auto_approve_level,
				auto_approve_sensitive: pick.auto_approve_sensitive
			});
			if (destroyed) return;
			const fresh = await listServiceGroups(svc.id, ctrl.signal);
			if (destroyed || ctrl.signal.aborted) return;
			serviceGroups = fresh;
		} catch (e) {
			if (destroyed || ctrl.signal.aborted) return;
			error = e instanceof ApiError ? `Failed to add group (${e.status})` : 'Failed to add group';
		} finally {
			savingGroup = false;
		}
	}

	async function removeGroupGrant(ref: ServiceGroupRef) {
		if (!svc) return;
		try {
			await groupsApi.removeGrant(ref.group_id, ref.grant_id);
			serviceGroups = serviceGroups.filter((g) => g.grant_id !== ref.grant_id);
		} catch (e) {
			error = e instanceof ApiError ? `Failed to remove group (${e.status})` : 'Failed to remove group';
		}
	}

	async function changeGrantAutoApproveLevel(ref: ServiceGroupRef, auto_approve_level: string) {
		if (auto_approve_level === ref.auto_approve_level) return;
		try {
			const fresh = await groupsApi.patchGrant(ref.group_id, ref.grant_id, { auto_approve_level });
			serviceGroups = serviceGroups.map((g) =>
				g.grant_id === ref.grant_id
					? {
							...g,
							auto_approve_level: fresh.auto_approve_level,
							// Dropping to `none` switches the sensitive half off too.
							auto_approve_sensitive: fresh.auto_approve_sensitive
						}
					: g
			);
		} catch (e) {
			error = e instanceof ApiError ? `Failed to update grant (${e.status})` : 'Failed to update grant';
			// Force a re-render so any control whose DOM diverged from the
			// prop snaps back to the unchanged grant value.
			serviceGroups = [...serviceGroups];
		}
	}

	async function changeGrantAutoApproveSensitive(ref: ServiceGroupRef, auto_approve_sensitive: boolean) {
		if (auto_approve_sensitive === ref.auto_approve_sensitive) return;
		try {
			const fresh = await groupsApi.patchGrant(ref.group_id, ref.grant_id, {
				auto_approve_sensitive
			});
			serviceGroups = serviceGroups.map((g) =>
				g.grant_id === ref.grant_id
					? { ...g, auto_approve_sensitive: fresh.auto_approve_sensitive }
					: g
			);
		} catch (e) {
			error = e instanceof ApiError ? `Failed to update grant (${e.status})` : 'Failed to update grant';
			serviceGroups = [...serviceGroups];
		}
	}

	async function changeGrantAccessLevel(ref: ServiceGroupRef, access_level: string) {
		if (access_level === ref.access_level) return;
		try {
			const fresh = await groupsApi.patchGrant(ref.group_id, ref.grant_id, { access_level });
			// Lowering the ceiling clamps `auto_approve_level` server-side, so
			// fold both fields back — not just the one we asked to change.
			serviceGroups = serviceGroups.map((g) =>
				g.grant_id === ref.grant_id
					? {
							...g,
							access_level: fresh.access_level,
							auto_approve_level: fresh.auto_approve_level,
							auto_approve_sensitive: fresh.auto_approve_sensitive
						}
					: g
			);
		} catch (e) {
			error = e instanceof ApiError ? `Failed to update grant (${e.status})` : 'Failed to update grant';
			// `<select value={...}>` is one-way; without forcing a re-render
			// the dropdown would keep showing the rejected value the user
			// picked, even though the underlying grant didn't change.
			serviceGroups = [...serviceGroups];
		}
	}

	$effect(() => {
		// Re-run when the route param changes (client-side nav between services).
		if (id && !destroyed) {
			secretsLoaded = false;
			availableSecrets = [];
			void load();
		}
	});

	// Lazy-fetch secrets list once the loaded template indicates the secret-name
	// field will render. Soft-fails: on error the picker still works as
	// free-text entry.
	$effect(() => {
		if (secretsLoaded || !svc || isSystem) return;
		const fieldVisible =
			(usesSecret && !usesOAuth) ||
			(isMcp && template?.mcp?.auth_kind === 'bearer');
		if (!fieldVisible) return;
		secretsLoaded = true;
		secretsLoading = true;
		// Suggest only what this binding may name: the home vault's secrets
		// as bare names, plus — for an admin — the org vault's as `org/<name>`.
		const home = homeVault(svc);
		Promise.all([
			listSecrets(home ? { owner: home } : undefined),
			isAdmin ? listSecrets({ scope: 'org' }).catch(() => []) : Promise.resolve([])
		])
			.then(([own, org]) => {
				availableSecrets = [...own, ...org.map((s) => ({ ...s, name: `org/${s.name}` }))];
			})
			.catch(() => {
				/* leave empty — picker still works as free-text input */
			})
			.finally(() => {
				secretsLoading = false;
			});
	});

	$effect(() => {
		// System services don't expose a credentials tab — snap back to overview
		// if state somehow landed on credentials (e.g. rapid nav between
		// instances, or a ?tab=credentials deep-link at a system service).
		// Assign directly rather than via selectTab: routing the URL rewrite
		// through here would make `page` a dependency of an effect that also
		// writes the state it reads.
		if (isSystem && activeTab === 'credentials') {
			activeTab = 'overview';
		}
	});

	onDestroy(() => {
		destroyed = true;
		reconnectAbort?.abort();
		loadAbort?.abort();
	});
</script>

<svelte:head><title>{svc?.name ?? 'Service'} - Services - Overslash</title></svelte:head>

<div class="page">
	<a href="/services" class="back">← Back to services</a>

	{#if loading}
		<p class="muted">Loading…</p>
	{:else if !svc}
		<p class="muted">Service not found.</p>
	{:else}
		<header class="head">
			<div class="title-block">
				<ServiceIcon src={svc.icon_url} name={svc.name} size={40} />
				<div>
					<h1>{svc.name}</h1>
					<div class="sub">
						<span class="mono">{svc.template_key}</span>
						<StatusBadge variant={svc.template_source as 'global' | 'org' | 'user'} />
						<StatusBadge variant={svc.status} />
						{#if svc.credentials_status === 'needs_reconnect'}
							<StatusBadge variant="needs-reconnect" label="needs reconnection" />
						{:else if svc.credentials_status === 'partially_degraded'}
							<StatusBadge variant="partially-degraded" label="partial scopes" />
						{:else if svc.credentials_status === 'needs_authentication' && svc.status !== 'pending_setup'}
							<!-- A live service with nothing usable behind its credential —
							     typically the secret it was bound to has been deleted.
							     A pending one already reads "Awaiting setup". -->
							<StatusBadge variant="needs-setup" />
						{/if}
					</div>
					{#if svc.status === 'pending_setup'}
						<!-- The deadline, next to the badge that earns it. An
						     unfinished setup is swept after about a day, and
						     discovering that by absence is worse than a line of
						     text here. -->
						<p class="pending-note">
							Nothing can call this yet — its credentials have not been checked.
							Unfinished setups are deleted automatically after about a day.
						</p>
					{/if}
				</div>
			</div>
			<div class="head-actions">
				{#if isSystem}
					<StatusBadge variant="built-in" />
				{:else}
					<button
						type="button"
						class="btn"
						title="Open in API Explorer"
						onclick={() => goto(`/services?tab=api-explorer&service=${encodeURIComponent(svc?.id ?? '')}`)}
					>
						⌘ Try it
					</button>
					{#if svc.status !== 'archived'}
						<button type="button" class="btn" onclick={() => changeStatus('archived')}>Archive</button>
					{:else}
						<button type="button" class="btn" onclick={() => changeStatus('active')}>Restore</button>
					{/if}
					{#if svc.status === 'draft'}
						<button type="button" class="btn primary" onclick={() => changeStatus('active')}>
							Activate
						</button>
					{:else if svc.status === 'pending_setup'}
						<!-- Deliberately not the bare status PATCH the `draft`
						     button uses. This instance is waiting on a verdict,
						     so the primary action is to get one; going live
						     without one is still available, on the Credentials
						     tab where the verdict is rendered. -->
						<button
							type="button"
							class="btn primary"
							onclick={runTest}
							disabled={testing}
						>
							{testing ? 'Checking…' : 'Check and finish setup'}
						</button>
					{/if}
					<button
						type="button"
						class="btn danger"
						onclick={() => {
							keepConnection = false;
							confirmDelete = true;
						}}>Delete</button
					>
				{/if}
			</div>
		</header>

		{#if error}
			<div class="error">{error}</div>
		{/if}

		<nav class="tabs">
			{#each (isSystem ? TABS.filter((t) => t !== 'credentials') : TABS) as t}
				<button
					type="button"
					class="tab"
					class:active={activeTab === t}
					onclick={() => selectTab(t)}
				>
					{t}
				</button>
			{/each}
		</nav>

		{#if activeTab === 'overview'}
			<div class="card">
				<label class="field">
					<span class="label">Name</span>
					<input type="text" bind:value={editName} required minlength="1" disabled={isSystem} />
				</label>
				{#if urlInMain}
					<ServiceEndpointField
						id="edit-service-url"
						bind:url={editUrl}
						mcp={isMcp}
						defaultUrl={endpoint.defaultUrl}
						{inheritedUrl}
						required={editUrlRequired}
						{orgSecrets}
					/>
				{/if}
				{#if configSplit.main.length > 0}
					<ServiceInstanceConfig
						params={configSplit.main}
						bind:config={editConfig}
						inherited={template?.instance_defaults?.config}
						idPrefix="edit-service-config"
					/>
				{/if}
				{#if usesSecret && !usesOAuth && !isSystem && schemeKeyed}
					<ServiceCredentials
						slots={secretSlots}
						bind:credentials={editCredentials}
						available={availableSecrets}
						loading={secretsLoading}
						idPrefix="edit-service-cred"
					/>
				{:else if (usesSecret && !usesOAuth && !isSystem) || (isMcp && template?.mcp?.auth_kind === 'bearer' && !isSystem)}
					<div class="field">
						<label class="label" for="edit-service-secret">{#if isMcp}Bearer token secret name{:else}Secret name{/if}</label>
						<SecretNamePicker
							id="edit-service-secret"
							bind:value={editSecret}
							available={availableSecrets}
							loading={secretsLoading}
						/>
					</div>
				{/if}
				{#if mcpHeaderSlots.length > 0 && !isSystem}
					<ServiceCredentials
						slots={mcpHeaderSlots}
						bind:credentials={editCredentials}
						available={availableSecrets}
						loading={secretsLoading}
						idPrefix="edit-service-header-cred"
					/>
				{/if}
				{#if moreOptionsCount > 0}
					<MoreOptions bind:open={showMoreOptions} count={moreOptionsCount}>
						{#if endpoint.configurable && !urlInMain}
							<ServiceEndpointField
								id="edit-service-url"
								bind:url={editUrl}
								mcp={isMcp}
								defaultUrl={endpoint.defaultUrl}
								{inheritedUrl}
								{orgSecrets}
							/>
						{/if}
						{#if configSplit.more.length > 0}
							<ServiceInstanceConfig
								params={configSplit.more}
								bind:config={editConfig}
								inherited={template?.instance_defaults?.config}
								idPrefix="edit-service-config"
							/>
						{/if}
					</MoreOptions>
				{/if}
				<div class="row">
					<span class="label">Owner</span>
					<span title={ownerTitle(ownerScope)}>{ownerDisplay}</span>
				</div>
				<div class="row">
					<span class="label">Created</span>
					<span class="mono">{svc.created_at}</span>
				</div>
				<div class="row">
					<span class="label">Updated</span>
					<span class="mono">{svc.updated_at}</span>
				</div>
				{#if !isSystem}
					<div class="actions">
						<button type="button" class="btn primary" onclick={save} disabled={saving}>
							{saving ? 'Saving…' : 'Save changes'}
						</button>
					</div>
				{/if}
			</div>

			<div class="card">
				<div class="section-head">
					<h2>Groups</h2>
					<p class="muted small">Groups with a grant on this service. Members of these groups can reach its actions, subject to agent permissions.</p>
				</div>
				{#if serviceGroups.length === 0}
					<p class="muted">No groups have access to this service yet.</p>
				{:else}
					<table>
						<thead>
							<tr>
								<th>Group</th>
								<th>Access</th>
								<th>Auto-approve</th>
								<th>Sensitive</th>
								{#if !isSystem}<th class="actions-col"></th>{/if}
							</tr>
						</thead>
						<tbody>
							{#each serviceGroups as g (g.grant_id)}
								<tr>
									<td>
										{#if isOwnerOfGrant(g)}
											<span title="Auto-managed grant for the service owner">Myself</span>
										{:else}
											<a class="link" href={`/org/groups/${g.group_id}`}>{g.group_name}</a>
										{/if}
									</td>
									<td>
										{#if canRemoveGrant(g)}
											<select
												class="access-select"
												value={g.access_level}
												onchange={(e) =>
													changeGrantAccessLevel(g, (e.currentTarget as HTMLSelectElement).value)}
												aria-label="Access level"
											>
												<option value="read">read</option>
												<option value="write">write</option>
												<option value="admin">admin</option>
											</select>
										{:else}
											<span class="mono">{g.access_level}</span>
										{/if}
									</td>
									<td>
										{#if canRemoveGrant(g)}
											<AutoApproveSelect
												value={g.auto_approve_level}
												accessLevel={g.access_level}
												onchange={(level) => changeGrantAutoApproveLevel(g, level)}
											/>
										{:else}
											{g.auto_approve_level}
										{/if}
									</td>
									<td>
										{#if canRemoveGrant(g)}
											<SensitiveToggle
												checked={g.auto_approve_sensitive}
												level={g.auto_approve_level}
												onchange={(on) => changeGrantAutoApproveSensitive(g, on)}
												sensitiveActions={sensitiveActionKeys}
											/>
										{:else}
											{g.auto_approve_sensitive ? 'yes' : 'no'}
										{/if}
									</td>
									{#if !isSystem}
										<td class="actions-col">
											{#if canRemoveGrant(g)}
												<button
													type="button"
													class="btn small danger"
													onclick={() => removeGroupGrant(g)}
												>
													Remove
												</button>
											{/if}
										</td>
									{/if}
								</tr>
							{/each}
						</tbody>
					</table>
				{/if}
				{#if ownerSelfGrantMissing}
					<div class="restore-self">
						<p class="muted small">
							You removed your Myself grant on this service. Restore it to use
							the service again — agents you own get auto-approved reads via
							the Myself group.
						</p>
						<button
							type="button"
							class="btn primary"
							onclick={restoreSelfGrant}
							disabled={restoringSelf}
						>
							{restoringSelf ? 'Restoring…' : 'Restore Myself grant'}
						</button>
					</div>
				{/if}
				{#if isAdmin && !isSystem}
					{#if unassignedGroups.length > 0}
						<GroupGrantPicker
							groups={allGroups}
							excludeIds={[...assignedGroupIds]}
							busy={savingGroup}
							onadd={addGroupGrant}
						/>
					{:else if allGroups.length === 0}
						<p class="muted small">No groups exist yet. Create one in <a href="/org/groups" class="link">Org → Groups</a>.</p>
					{:else}
						<p class="muted small">All groups already have access to this service.</p>
					{/if}
				{/if}
			</div>
		{:else if activeTab === 'credentials'}
			<div class="card">
				{#if svc?.test_action}
					<!-- The whole credentials tab answers "is this wired up?"; this
					     is the only part that answers it by asking the upstream.
					     Works for both auth kinds, which is what makes a
					     reconnected OAuth service verifiable too.

					     On a service still awaiting setup the same button also
					     finishes it, and the override below it lives here
					     rather than in the header because this is where the
					     verdict it overrides is rendered. -->
					<div class="row test-row">
						<span class="label">{svc.status === 'pending_setup' ? 'Finish setup' : 'Test'}</span>
						<div class="test-body">
							<button type="button" class="btn" onclick={runTest} disabled={testing}
								title={svc.test_action.summary ?? `Runs ${svc.test_action.action}`}>
								{#if testing}
									Checking…
								{:else if svc.status === 'pending_setup'}
									Check and finish setup
								{:else}
									Test service
								{/if}
							</button>
							<TestResult result={testResult} running={testing} onRetry={runTest} />
							{#if svc.status === 'pending_setup' && probeRejected(testResult) && !testing}
								<p class="override-note">
									{#if failureKind(testResult) === 'unreachable'}
										Nothing answered at that address. If it is only reachable from your
										own network the credential may be fine — but nothing will work
										until Overslash can reach it either.
									{:else if failureKind(testResult) === 'rejected'}
										{svc.name} refused this credential. Activating will not change that —
										the first real call fails the same way.
									{:else}
										{svc.name} answered with an error rather than refusing the
										credential outright — read it above. A bad key does not always
										come back as a 401.
									{/if}
								</p>
								<!-- `activate?force=true`, not the status PATCH: it runs
								     no probe either, and the PATCH would skip the
								     `service.activated` event an agent may be
								     blocked on. -->
								<button
									type="button"
									class="btn danger"
									onclick={forceActivate}
									disabled={testing}
								>
									Activate anyway
								</button>
							{/if}
						</div>
					</div>
				{/if}
				{#if hasModeChoice && !isSystem}
					<div class="row auth-modes">
						<span class="label">Method</span>
						<div class="auth-mode-body">
							<div class="auth-mode-row">
								{#each modes as mode (mode.key)}
									<button
										type="button"
										class="auth-mode"
										class:selected={activeMode?.key === mode.key}
										disabled={switchingMode || activeMode?.key === mode.key}
										onclick={() => switchAuthMode(mode.key)}
									>
										<span class="auth-mode-label">{mode.label || mode.key}</span>
										{#if mode.description}
											<small>{mode.description}</small>
										{/if}
									</button>
								{/each}
							</div>
							<small class="hint">
								This template accepts either. Switching keeps the other method's
								credential, so you can switch back without entering it again — but
								the service returns to setup until the new one has been checked.
							</small>
							{#if modeSetupUrl}
								<div class="auth-mode-setup">
									<span>Send this link to whoever has the credential:</span>
									<code>{modeSetupUrl}</code>
								</div>
							{/if}
						</div>
					</div>
				{/if}
				{#if usesOAuth}
					<div class="row">
						<span class="label">Provider</span>
						<span>{oauthProvider}</span>
					</div>
					<div class="row">
						<span class="label">Status</span>
						{#if currentConnection}
							<StatusBadge variant="connected" />
							<span class="conn-label">
								<ConnectionAvatar
									provider={currentConnection.provider_key}
									accountEmail={currentConnection.account_email}
									picture={currentConnection.account_picture}
									size={24}
									label={oauthProvider}
								/>
								<span class="muted">{connectionLabel(currentConnection)}</span>
							</span>
						{:else}
							<StatusBadge variant="needs-setup" />
						{/if}
					</div>
					{#if currentConnection && currentConnection.scopes.length > 0}
						<div class="row scope-row">
							<span class="label">Scopes</span>
							<div class="scope-chips">
								{#each currentConnection.scopes as s}
									<span class="scope-chip">{s}</span>
								{/each}
							</div>
						</div>
					{/if}
					{#if currentConnection && missingScopes.length > 0}
						<div class="scope-warning">
							<div>
								<strong>Missing scopes.</strong> This connection doesn't cover
								everything the template declares:
								<ul>
									{#each missingScopes as s}
										<li class="mono small">{s}</li>
									{/each}
								</ul>
								Actions that need these scopes will fail until the connection
								is upgraded — the provider will skip the consent screen for
								scopes you've already granted.
							</div>
							<button
								type="button"
								class="btn"
								onclick={startScopeUpgrade}
								disabled={upgrading}
							>
								{upgrading ? 'Waiting…' : 'Request additional access'}
							</button>
						</div>
					{/if}
					<div class="field">
						<span class="label">Connection</span>
						<select bind:value={editConnection}>
							<option value="">— None —</option>
							{#each matchingConnections as c}
								<option value={c.id}>{connectionLabel(c)}</option>
							{/each}
						</select>
					</div>
					{#if !isSystem}
						<div class="field toggle-field">
							<ToggleSwitch
								checked={editUseDefaultConnection}
								onchange={(v) => (editUseDefaultConnection = v)}
								labelledby="edit-use-default-connection-label"
							/>
							<span id="edit-use-default-connection-label">
								Fall back to the default connection for this provider when none is pinned
							</span>
						</div>
						{#if !editUseDefaultConnection}
							<small class="hint">
								Off: calls fail with <code>needs_authentication</code> until a connection is
								explicitly bound. Used for white-label services with a dedicated connection.
							</small>
						{/if}
					{/if}
					<div class="actions">
						{#if ownedByOther}
							<small class="hint">
								Only the service's owner can connect or reconnect its account.
							</small>
						{:else if reauthTarget}
							<button
								type="button"
								class="btn"
								onclick={reconnect}
								disabled={connecting}
								title="Re-authorize {connectionLabel(reauthTarget)} in place"
							>
								{connecting && !connectingAnother ? 'Waiting…' : 'Reconnect'}
							</button>
							<button type="button" class="btn" onclick={connectAnother} disabled={connecting}>
								{connecting && connectingAnother ? 'Waiting…' : 'Connect another account'}
							</button>
						{:else}
							<button type="button" class="btn" onclick={reconnect} disabled={connecting}>
								{connecting ? 'Waiting…' : 'Connect'}
							</button>
						{/if}
						<button type="button" class="btn primary" onclick={save} disabled={saving}>
							{saving ? 'Saving…' : 'Save'}
						</button>
					</div>
				{:else if usesSecret && schemeKeyed}
					<ServiceCredentials
						slots={secretSlots}
						bind:credentials={editCredentials}
						available={availableSecrets}
						loading={secretsLoading}
						idPrefix="cred-tab"
					/>
					<div class="actions">
						<button type="button" class="btn primary" onclick={save} disabled={saving}>
							{saving ? 'Saving…' : 'Save'}
						</button>
					</div>
				{:else if usesSecret || (isMcp && template?.mcp?.auth_kind === 'bearer')}
					<div class="field">
						<label class="label" for="edit-service-secret">{#if isMcp}Bearer token secret name{:else}Secret name{/if}</label>
						<SecretNamePicker
							id="edit-service-secret"
							bind:value={editSecret}
							available={availableSecrets}
							loading={secretsLoading}
						/>
					</div>
					{#if mcpHeaderSlots.length > 0}
						<ServiceCredentials
							slots={mcpHeaderSlots}
							bind:credentials={editCredentials}
							available={availableSecrets}
							loading={secretsLoading}
							idPrefix="cred-tab-header"
						/>
					{/if}
					<div class="actions">
						<button type="button" class="btn primary" onclick={save} disabled={saving}>
							{saving ? 'Saving…' : 'Save'}
						</button>
					</div>
				{:else}
					<p class="muted">This template doesn't require credentials.</p>
				{/if}
			</div>
		{:else}
			<div class="card">
				{#if template?.runtime === 'mcp'}
					<div class="mcp-header">
						<div class="mcp-meta">
							<span class="mono">MCP · {svc?.url ?? template.mcp?.url ?? ''}</span>
							<span class="muted">
								{#if template.mcp?.autodiscover === false}
									discovery disabled
								{:else if svc?.discovered_at}
									last resync: {svc.discovered_at}
								{:else}
									never resynced
								{/if}
							</span>
						</div>
						<!-- Resync runs against this instance (which carries the url/
						     secret or OAuth connection), so it works for global-template
						     instances and OAuth servers too — offer it whenever autodiscover
						     is on and an effective URL exists. -->
						{#if template.mcp?.autodiscover !== false && (svc?.url || template.mcp?.url)}
							<button
								type="button"
								class="btn"
								disabled={resyncing}
								onclick={resyncMcpTools}
							>
								{resyncing ? 'Resyncing…' : 'Resync tools'}
							</button>
						{/if}
					</div>
					{#if resyncError}
						<p class="error">{resyncError}</p>
					{/if}
				{/if}
				{#if actions.length === 0}
					<p class="muted">No actions defined.</p>
				{:else if template?.runtime === 'mcp'}
					<table>
						<thead>
							<tr>
								<th>Tool</th>
								<th>Description</th>
								<th>Risk</th>
								<th></th>
							</tr>
						</thead>
						<tbody>
							{#each topLevelActions as a}
								<tr class:disabled={a.disabled}>
									<td><span class="mono">{a.mcp_tool ?? a.key}</span></td>
									<!-- The one-line label; the full agent-facing description can run to
									     a paragraph, so it rides as the hover title instead of the cell. -->
									<td title={a.summary ? a.description : undefined}
										>{a.summary ?? a.description}</td
									>
									<td
										><span
											class="mono"
											title={a.risk === 'dynamic'
												? 'Classified per call: the SQL is parsed — read-only SELECTs run as read, anything else routes to approval'
												: undefined}>{a.risk}</span
										></td
									>
									<td>
										{#if a.disabled}<span class="pill pill-muted">hidden</span>{/if}
										{#if a.sensitive}<span class="pill pill-sensitive" title={SENSITIVE_TITLE}
												>sensitive</span
											>{/if}
										{#if a.wait_mode && a.wait_mode !== 'sync'}<span
											class="pill pill-defer"
											title="This action declares execution: &quot;{a.wait_mode}&quot;. A call that names no execution mode of its own may answer 202 accepted with an execution to poll, rather than the result. Pass execution: &quot;sync&quot; to insist on the answer inline."
											>{a.wait_mode}</span
										>{/if}
										{#if a.pagination}<span
											class="pill pill-page"
											title={paginationTitle(a.pagination)}>pages</span
										>{/if}
									</td>
								</tr>
								{#each a.subactions ?? [] as v (v.key)}
									<tr class="subaction" class:disabled={a.disabled}>
										<td><span class="mono">↳ {v.key}</span></td>
										<td>{v.description}</td>
										<td><span class="mono">{v.risk}</span></td>
										<td>
											{#if v.callable}<span class="pill pill-callable" title={callableTitle(a, v)}
													>callable</span
												>{:else}<span class="pill pill-muted" title={classifiedTitle(a, v)}
													>classified</span
												>{/if}
										</td>
									</tr>
								{/each}
							{/each}
						</tbody>
					</table>
				{:else}
					<table>
						<thead>
							<tr>
								<th>Method</th>
								<th>Path</th>
								<th>Description</th>
								<th>Risk</th>
							</tr>
						</thead>
						<tbody>
							{#each topLevelActions as a}
								<tr>
									<td><span class="method">{a.method}</span></td>
									<td><span class="mono">{a.path}</span></td>
									<td title={a.summary ? a.description : undefined}
										>{a.summary ?? a.description}</td
									>
									<td
										><span
											class="mono"
											title={a.risk === 'dynamic'
												? 'Classified per call: the SQL is parsed — read-only SELECTs run as read, anything else routes to approval'
												: undefined}>{a.risk}</span
										>
										{#if a.sensitive}<span class="pill pill-sensitive" title={SENSITIVE_TITLE}
												>sensitive</span
											>{/if}
										{#if a.wait_mode && a.wait_mode !== 'sync'}<span
											class="pill pill-defer"
											title="This action declares execution: &quot;{a.wait_mode}&quot;. A call that names no execution mode of its own may answer 202 accepted with an execution to poll, rather than the result. Pass execution: &quot;sync&quot; to insist on the answer inline."
											>{a.wait_mode}</span
										>{/if}
										{#if a.pagination}<span
											class="pill pill-page"
											title={paginationTitle(a.pagination)}>pages</span
										>{/if}</td
									>
								</tr>
								{#each a.subactions ?? [] as v (v.key)}
									<tr class="subaction">
										<td></td>
										<td><span class="mono">↳ {v.key}</span></td>
										<td>{v.description}</td>
										<td
											><span class="mono">{v.risk}</span>
											{#if v.callable}<span class="pill pill-callable" title={callableTitle(a, v)}
													>callable</span
												>{:else}<span class="pill pill-muted" title={classifiedTitle(a, v)}
													>classified</span
												>{/if}</td
										>
									</tr>
								{/each}
							{/each}
						</tbody>
					</table>
				{/if}
			</div>
		{/if}
	{/if}
</div>

<ConfirmDialog
	open={confirmDelete}
	title="Delete service?"
	message={svc
		? `Delete ${svc.name}? Agents using this service will lose access. This cannot be undone.` +
			(svc.connection_id
				? ' Its OAuth connection is also removed if no other service uses it.'
				: '')
		: ''}
	confirmLabel="Delete"
	danger
	onconfirm={doDelete}
	oncancel={() => (confirmDelete = false)}
>
	{#if svc?.connection_id}
		<label class="keep-conn">
			<input type="checkbox" bind:checked={keepConnection} />
			<span>Keep the OAuth connection (don't remove even if unused)</span>
		</label>
	{/if}
</ConfirmDialog>

<style>
	.keep-conn {
		display: flex;
		align-items: flex-start;
		gap: 0.5rem;
		margin: -0.5rem 0 1.25rem;
		font-size: 0.85rem;
		color: var(--color-text-muted);
		cursor: pointer;
	}
	.keep-conn input {
		margin-top: 0.15rem;
	}
	.page {
		max-width: 1000px;
	}
	.back {
		display: inline-block;
		font-size: 0.85rem;
		color: var(--color-text-muted);
		text-decoration: none;
		margin-bottom: 0.5rem;
	}
	.title-block {
		display: flex;
		align-items: center;
		gap: 0.75rem;
		min-width: 0;
	}
	.head {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: 1rem;
		margin-bottom: 1rem;
	}
	h1 {
		font: var(--text-h1);
		margin: 0 0 0.35rem;
	}
	.sub {
		display: flex;
		gap: 0.5rem;
		align-items: center;
		flex-wrap: wrap;
	}
	.override-note {
		margin: 0;
		font-size: 0.8rem;
		color: #b91c1c;
		max-width: 52ch;
		line-height: 1.5;
	}
	.pending-note {
		margin: 0.35rem 0 0;
		font-size: 0.8rem;
		color: var(--color-text-muted, #6b7280);
		max-width: 46ch;
		line-height: 1.5;
	}
	.head-actions {
		display: flex;
		gap: 0.4rem;
	}
	.error {
		background: rgba(220, 38, 38, 0.08);
		border: 1px solid rgba(220, 38, 38, 0.3);
		color: #b91c1c;
		border-radius: 6px;
		padding: 0.6rem 0.9rem;
		margin-bottom: 1rem;
		font-size: 0.85rem;
	}
	.tabs {
		display: flex;
		gap: 0.25rem;
		border-bottom: 1px solid var(--color-border);
		margin-bottom: 1rem;
	}
	.tab {
		background: none;
		border: none;
		padding: 0.6rem 1rem;
		cursor: pointer;
		font: inherit;
		color: var(--color-text-muted);
		text-transform: capitalize;
		border-bottom: 2px solid transparent;
		font-size: 0.88rem;
	}
	.tab.active {
		color: var(--color-text);
		border-bottom-color: var(--color-primary, #6366f1);
	}
	.card {
		background: var(--color-surface);
		border: 1px solid var(--color-border);
		border-radius: 10px;
		padding: 1.5rem;
		display: flex;
		flex-direction: column;
		gap: 1rem;
	}
	.field {
		display: flex;
		flex-direction: column;
		gap: 0.4rem;
	}
	.field input[type='text'],
	.field select,
	.access-select {
		padding: 0.5rem 0.7rem;
		border-radius: 6px;
		border: 1px solid var(--color-border);
		background: var(--color-bg);
		color: inherit;
		font: inherit;
		font-size: 0.9rem;
	}
	.label {
		font-size: 0.72rem;
		color: var(--color-text-muted);
		text-transform: uppercase;
		letter-spacing: 0.04em;
	}
	.row {
		display: flex;
		gap: 0.6rem;
		align-items: center;
		font-size: 0.88rem;
	}
	.row .label {
		min-width: 80px;
	}
	.mono {
		font-family: var(--font-mono);
		font-size: 0.82rem;
	}
	.conn-label {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		min-width: 0;
	}
	.muted {
		color: var(--color-text-muted);
	}
	.mcp-header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 1rem;
		padding: 0 0 0.75rem 0;
		border-bottom: 1px solid var(--color-border);
		margin-bottom: 0.75rem;
	}
	.mcp-meta {
		display: flex;
		flex-direction: column;
		gap: 0.2rem;
	}
	tr.disabled {
		opacity: 0.55;
	}
	.pill {
		display: inline-block;
		padding: 0.1rem 0.5rem;
		border-radius: 999px;
		font-size: 0.7rem;
		border: 1px solid transparent;
	}
	.pill-muted {
		background: rgba(120, 120, 120, 0.12);
		color: var(--color-text-muted);
		border-color: rgba(120, 120, 120, 0.25);
	}
	/* Not a warning — a declaration. The action is telling the caller its
	   result may arrive out of band, which is a property worth spotting in a
	   list, not a problem to fix. */
	.pill-defer {
		background: rgba(90, 140, 220, 0.12);
		color: var(--color-text-muted);
		border-color: rgba(90, 140, 220, 0.35);
		margin-left: 0.35rem;
	}
	/* Same register as .pill-defer: a declaration about the response shape,
	   not a problem. This one is good news — the action is bounded. */
	tr.subaction td {
		font-size: 0.85rem;
		color: var(--color-text-muted);
	}
	tr.subaction td:first-child .mono {
		padding-left: 0.75rem;
	}
	/* A variant agents can call by name — the same register as the other
	   declarations, distinct enough to tell from a classify-only variant. */
	.pill-callable {
		background: rgba(160, 110, 220, 0.12);
		color: var(--color-text-muted);
		border-color: rgba(160, 110, 220, 0.35);
	}
	.pill-page {
		background: rgba(90, 190, 140, 0.12);
		color: var(--color-text-muted);
		border-color: rgba(90, 190, 140, 0.35);
		margin-left: 0.35rem;
	}
	/* Unlike the declarations above, this one changes who gets asked: a
	   sensitive action needs a human even where reads are auto-approved, so it
	   borrows the warning tone the approval card uses for the same fact. */
	.pill-sensitive {
		background: var(--badge-bg-warning);
		color: var(--color-warning);
		border-color: rgba(235, 176, 31, 0.35);
		margin-left: 0.35rem;
	}
	.actions {
		display: flex;
		justify-content: flex-end;
		gap: 0.5rem;
	}
	.btn {
		padding: 0.5rem 1rem;
		border-radius: 6px;
		border: 1px solid var(--color-border);
		background: var(--color-bg);
		color: var(--color-text);
		cursor: pointer;
		font: inherit;
		font-size: 0.85rem;
	}
	.btn:disabled {
		opacity: 0.6;
		cursor: not-allowed;
	}
	.btn.primary {
		background: var(--color-primary, #6366f1);
		color: white;
		border-color: var(--color-primary, #6366f1);
	}
	.btn.danger {
		color: #b91c1c;
		border-color: rgba(220, 38, 38, 0.35);
	}
	table {
		width: 100%;
		border-collapse: collapse;
		font-size: 0.85rem;
	}
	th,
	td {
		padding: 0.6rem 0.7rem;
		text-align: left;
		border-bottom: 1px solid var(--color-border);
	}
	th {
		font-size: 0.72rem;
		text-transform: uppercase;
		letter-spacing: 0.05em;
		color: var(--color-text-muted);
	}
	tbody tr:last-child td {
		border-bottom: none;
	}
	.method {
		display: inline-block;
		padding: 0.1rem 0.45rem;
		border-radius: 4px;
		background: var(--color-bg);
		border: 1px solid var(--color-border);
		font-family: var(--font-mono);
		font-size: 0.72rem;
	}
	p {
		margin: 0;
		font-size: 0.9rem;
	}
	.section-head h2 {
		margin: 0 0 0.25rem;
		font-size: 0.95rem;
	}
	.section-head .small {
		font-size: 0.8rem;
	}
	.small {
		font-size: 0.75rem;
	}
	.link {
		color: var(--color-primary, #6366f1);
		text-decoration: none;
	}
	.link:hover {
		text-decoration: underline;
	}
	.actions-col {
		text-align: right;
		white-space: nowrap;
	}
	.restore-self {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
		padding-top: 0.5rem;
		margin-top: 0.5rem;
		border-top: 1px dashed var(--color-border);
	}
	.restore-self p {
		margin: 0;
		flex: 1 1 240px;
	}
	.scope-row {
		align-items: flex-start;
	}
	.scope-chips {
		display: flex;
		flex-wrap: wrap;
		gap: 0.3rem;
	}
	.scope-chip {
		background: var(--color-bg);
		border: 1px solid var(--color-border);
		border-radius: 999px;
		padding: 0.1rem 0.55rem;
		font-family: var(--font-mono);
		font-size: 0.72rem;
		color: var(--color-text-muted);
	}
	.scope-warning {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: 1rem;
		background: rgba(245, 158, 11, 0.08);
		border: 1px solid rgba(245, 158, 11, 0.3);
		border-radius: 8px;
		padding: 0.75rem 0.9rem;
		margin: 0.5rem 0;
		font-size: 0.85rem;
		color: #92400e;
	}
	.scope-warning ul {
		margin: 0.3rem 0;
		padding-left: 1.2rem;
	}
	.test-row {
		align-items: flex-start;
	}
	.test-body {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: 0.5rem;
		flex: 1;
		min-width: 0;
	}
	/* The verdict wants the row's full width; the button does not. */
	.test-body :global(.verdict) {
		align-self: stretch;
	}

	/* Auth-method switcher, shown only when the template offers alternatives. */
	.auth-modes .auth-mode-body {
		display: flex;
		flex-direction: column;
		flex: 1;
	}
	.auth-modes .auth-mode-row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
		margin-bottom: 0.35rem;
	}
	.auth-mode {
		flex: 1 1 14rem;
		display: flex;
		flex-direction: column;
		gap: 0.15rem;
		align-items: flex-start;
		text-align: left;
		padding: 0.6rem;
		border: 1px solid var(--color-border);
		border-radius: var(--radius-sm);
		background: none;
		cursor: pointer;
		color: inherit;
		font: inherit;
	}
	.auth-mode:hover:not(:disabled) {
		background: var(--color-surface);
	}
	.auth-mode.selected {
		border-color: var(--color-primary);
		background: var(--color-primary-bg);
		cursor: default;
	}
	.auth-mode:disabled:not(.selected) {
		opacity: 0.6;
		cursor: progress;
	}
	.auth-mode-label {
		font-weight: 500;
	}
	.auth-mode-setup {
		margin-top: 0.5rem;
		display: flex;
		flex-direction: column;
		gap: 0.25rem;
	}
	.auth-mode-setup code {
		word-break: break-all;
		font-family: var(--font-mono);
	}
</style>