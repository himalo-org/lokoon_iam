-- Every app signs in with its own form: nothing uses redirects or authorization codes any more.
-- Products are registered by a developer with an admin account instead of being built in.

-- Products earlier versions built in stay, as ordinary registered apps (same ids, secrets and
-- roles), so they keep working and are edited in the admin console from now on. Their tokens'
-- audiences move from the old built-in scopes to the client's `audiences` attribute.
UPDATE clients SET
    managed = FALSE,
    attributes = attributes || jsonb_build_object('audiences', to_jsonb(ARRAY(
        SELECT m.api FROM (VALUES ('aud-places', 'lokoon-places-api'),
                                  ('aud-events', 'lokoon-events-api')) AS m(scope, api)
        WHERE m.scope = ANY(clients.default_scopes)))),
    default_scopes = array_remove(array_remove(default_scopes, 'aud-places'), 'aud-events')
WHERE managed
  AND client_id IN ('lokoon-places-web', 'lokoon-places-api', 'lokoon-events-web',
                    'lokoon-events-api', 'lokoon-mobile');

-- The auth-service's own account pages signed in through a redirect; the account portal replaces them.
DELETE FROM clients WHERE client_id = 'account-console';

DROP TABLE auth_codes;
ALTER TABLE clients DROP COLUMN redirect_uris, DROP COLUMN post_logout_uris;
-- identity_providers and federated_identities are no longer read (sign-in through another
-- provider needs a redirect). Their rows are kept, not deleted.
