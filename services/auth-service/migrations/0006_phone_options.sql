-- What each realm allows with phone numbers. All off until the realm's developer turns them on.
ALTER TABLE realms
    ADD COLUMN phone_login        BOOLEAN NOT NULL DEFAULT FALSE, -- sign in with a texted code
    ADD COLUMN phone_registration BOOLEAN NOT NULL DEFAULT FALSE, -- a texted code to a new number creates the account
    ADD COLUMN sms_mfa            BOOLEAN NOT NULL DEFAULT FALSE; -- a texted code counts as the second factor

-- A sign-up code belongs to no account yet.
ALTER TABLE phone_codes ALTER COLUMN user_id DROP NOT NULL;
