// PR screenshots for sensitive actions (`x-overslash-sensitive`).
//
// A template marks actions that read private data (message bodies, contacts,
// file contents). They ask a human even under a grant that auto-approves
// reads, unless that grant also opts into sensitive actions. Three surfaces:
//
//   1. /services/{id}   — "sensitive" pills on the action list, and the
//                          "Sensitive" column on the grants table, its own
//                          toggle beside Auto-approve (on → warning line)
//   2. /org/groups/{id} — the same column on an org group's grants
//   3. /approvals/{id}  — the "Sensitive" badge on an approval the gate filed
//   4. /services/new    — the Sensitive field in the wizard's group picker
//
// The service is a small apiKey template registered here rather than a shipped
// one: an OAuth template would stop at `needs_authentication` before the gate
// ever ran, and the approval frame needs the gate to run.
//
// Prereq: `make e2e-up`. Output: dashboard/screenshots/sensitive-*.png.

import {
	api,
	login,
	makeSnapper,
	seedApproval,
	seedGroup,
	seedGroupGrant,
	seedSecret,
	seedService
} from '../tests/scenarios/index.mjs';

const session = await login('admin');
const snap = await makeSnapper(session);

const key = `inbox_demo_${Date.now()}`;
const openapi = `openapi: 3.1.0
info:
  title: Inbox (demo)
  key: ${key}
servers:
  - url: https://inbox.example.com
components:
  securitySchemes:
    token:
      type: apiKey
      in: header
      name: Authorization
      x-overslash-template:
        lang: jq
        expr: '"Bearer " + .token'
      default_secret_name: ${key}_token
paths:
  /labels:
    get:
      operationId: list_labels
      summary: List labels
      risk: read
  /messages/{id}:
    get:
      operationId: get_message
      summary: Read the message {id}
      risk: read
      sensitive: true
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
  /contacts:
    get:
      operationId: list_contacts
      summary: List contacts
      risk: read
      sensitive: true
  /messages:
    post:
      operationId: send_message
      summary: Send a message
      risk: write
`;

try {
	await api(session, '/v1/templates', {
		method: 'POST',
		body: { openapi, user_level: false }
	});
	await seedSecret(session, { name: `${key}_token`, value: 'demo-token' });
	const svc = await seedService(session, {
		templateKey: key,
		name: key,
		secretName: `${key}_token`
	});

	// 1. Service detail: the Myself grant's sensitive box (Overview tab), then
	//    the "sensitive" pills (Actions tab).
	{
		const { page, ctx } = await snap.navigateAndSnap('sensitive-service-grant', `/services/${svc.id}`, {
			viewport: { width: 1280, height: 1000 },
			waitFor: async (p) => {
				await p.getByRole('switch', { name: 'Sensitive actions' }).first().waitFor({ timeout: 15_000 });
				await p.waitForTimeout(400);
			}
		});

		await page.getByRole('switch', { name: 'Sensitive actions' }).first().click();
		await page.getByText(/read private data on this service/).first().waitFor({ timeout: 10_000 });
		await page.waitForTimeout(300);
		await snap.snap(page, 'sensitive-service-grant-included');

		// Dropping auto-approval to `none` switches the sensitive half off with
		// it — the row re-renders from the PATCH response.
		await page.locator('select.level-select').first().selectOption('none');
		await page.waitForTimeout(600);
		await snap.snap(page, 'sensitive-service-grant-level-none');

		await page.locator('nav.tabs button.tab', { hasText: 'actions' }).click();
		await page.locator('.pill-sensitive').first().waitFor({ timeout: 15_000 });
		await page.waitForTimeout(300);
		await snap.snap(page, 'sensitive-service-actions');
		await ctx.close();
	}

	// 2. Org group detail: the same box on a shared group's grant.
	{
		const group = await seedGroup(session, {
			name: `Support-${Date.now()}`,
			description: 'Reads the shared inbox'
		});
		await seedGroupGrant(session, group.id, {
			serviceInstanceId: svc.id,
			accessLevel: 'read',
			autoApproveLevel: 'read',
			autoApproveSensitive: true
		});
		await snap.navigateAndSnap('sensitive-group-grant', `/org/groups/${group.id}`, {
			viewport: { width: 1280, height: 800 },
			waitFor: async (p) => {
				await p.getByRole('switch', { name: 'Sensitive actions' }).first().waitFor({ timeout: 15_000 });
				await p.waitForTimeout(400);
			}
		});
	}

	// 3. An approval for a sensitive read carries the badge.
	{
		const approval = await seedApproval(session, {
			templateKey: key,
			action: 'get_message',
			params: { id: 'msg_8812' }
		});
		await snap.navigateAndSnap('sensitive-approval', `/approvals/${approval.id}`, {
			viewport: { width: 1280, height: 900 },
			waitFor: async (p) => {
				await p.getByText('Sensitive', { exact: true }).first().waitFor({ timeout: 15_000 });
				await p.waitForTimeout(400);
			}
		});
	}

	// 4. Create wizard: the group picker offers the toggle too, and the picked
	//    grant lists "+ sensitive".
	{
		const { page, ctx } = await snap.navigateAndSnap(
			'sensitive-wizard-picker',
			`/services/new?template=${key}`,
			{
				viewport: { width: 1280, height: 1000 },
				waitFor: async (p) => {
					const userLevel = p.getByRole('switch', { name: /create as user-level/i });
					await userLevel.waitFor({ timeout: 15_000 });
					if ((await userLevel.getAttribute('aria-checked')) === 'true') await userLevel.click();
					const field = p.locator('.groups-field');
					await field.locator('select').first().selectOption({ label: 'Everyone' });
					await field.locator('select.level-select').selectOption('read');
					await field.getByRole('switch', { name: 'Sensitive actions' }).click();
					await field.getByText(/read private data on this service/).waitFor({ timeout: 10_000 });
					await p.waitForTimeout(300);
				}
			}
		);
		const field = page.locator('.groups-field');
		await field.getByRole('button', { name: 'Add group' }).click();
		await field.locator('.grant-meta', { hasText: /^sensitive$/ }).waitFor({ timeout: 10_000 });
		await page.waitForTimeout(300);
		await snap.snap(page, 'sensitive-wizard-picked');
		await ctx.close();
	}

	console.log('[sensitive-actions] done');
} finally {
	await snap.close();
}
