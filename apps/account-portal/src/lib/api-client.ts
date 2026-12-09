import { ApiError, LokoonApiClient, LokoonAuthClient, type PasskeyOptions } from "@himalo-org/auth-sdk";
import { getPortalAuthConfig } from "./auth-config";
import type {
  ConsentRecord,
  DeleteAccountResponse,
  InAppNotification,
  IdpApplication,
  IdpCredentialContainer,
  IdpDevice,
  IdpSession,
  OrganizationInvitation,
  PaginatedInAppNotifications,
  PersonalDataExport,
  UserPreferences,
  UserProfile,
} from "./types";
import type {
  NotificationPreferencesFormValues,
  PrivacyPreferencesFormValues,
  ProfileUpdateFormValues,
} from "./schemas";

export interface OptimisticLockConflictDetail {
  error: "optimistic_lock_conflict";
  message: string;
  expected_version: number;
  actual_version: number;
}

export function parseOptimisticLockConflict(err: unknown): OptimisticLockConflictDetail | null {
  if (!(err instanceof ApiError) || err.status !== 409) {
    return null;
  }
  const body = err.responseBody as Record<string, unknown> | null;
  const detail =
    body && typeof body === "object" && "detail" in body && typeof body.detail === "object"
      ? (body.detail as Record<string, unknown>)
      : body;
  if (detail && detail.error === "optimistic_lock_conflict") {
    return {
      error: "optimistic_lock_conflict",
      message: String(detail.message ?? "Profile was updated elsewhere"),
      expected_version: Number(detail.expected_version ?? 0),
      actual_version: Number(detail.actual_version ?? 0),
    };
  }
  return null;
}

export class AccountPortalApi {
  private readonly api: LokoonApiClient;

  constructor(authClient: LokoonAuthClient, baseUrl = getPortalAuthConfig().apiProxyBase) {
    this.api = new LokoonApiClient(baseUrl, authClient);
  }

  // --- User Service (/api/v1/users/* via /api/proxy/users/*) ---

  getMe(): Promise<UserProfile> {
    return this.api.get<UserProfile>("/users/me");
  }

  updateMe(payload: ProfileUpdateFormValues): Promise<UserProfile> {
    const cleaned = {
      profile_version: payload.profile_version,
      full_name: payload.full_name,
      username: payload.username,
      display_name: payload.display_name || null,
      preferred_language: payload.preferred_language,
      timezone: payload.timezone,
      avatar_url: payload.avatar_url || null,
      phone_number: payload.phone_number || null,
      bio: payload.bio || null,
      city: payload.city || null,
      country_code: payload.country_code ? payload.country_code.toUpperCase() : null,
    };
    return this.api.patch<UserProfile>("/users/me", cleaned);
  }

  getMyPreferences(): Promise<UserPreferences> {
    return this.api.get<UserPreferences>("/users/me/preferences");
  }

  updateNotificationPreferences(
    profileVersion: number,
    prefs: NotificationPreferencesFormValues
  ): Promise<UserPreferences> {
    return this.api.patch<UserPreferences>("/users/me/preferences", {
      profile_version: profileVersion,
      notification_preferences: prefs,
    });
  }

  updatePrivacyPreferences(
    profileVersion: number,
    prefs: PrivacyPreferencesFormValues
  ): Promise<UserPreferences> {
    return this.api.patch<UserPreferences>("/users/me/preferences", {
      profile_version: profileVersion,
      privacy_preferences: prefs,
    });
  }

  listMyConsents(): Promise<ConsentRecord[]> {
    return this.api.get<ConsentRecord[]>("/users/me/consents");
  }

  recordConsent(input: {
    consent_type: string;
    consent_version: string;
    granted: boolean;
  }): Promise<ConsentRecord> {
    return this.api.post<ConsentRecord>("/users/me/consents", {
      ...input,
      source: "account_portal",
    });
  }

  exportPersonalData(): Promise<PersonalDataExport> {
    return this.api.get<PersonalDataExport>("/users/me/export");
  }

  requestAccountDeletion(input: {
    profile_version?: number;
    reason?: string;
  }): Promise<DeleteAccountResponse> {
    return this.api.post<DeleteAccountResponse>("/users/me/delete-request", {
      profile_version: input.profile_version,
      reason: input.reason || "user_self_service_deletion",
      deletion_mode: "anonymized",
    });
  }

  // --- Notification Service (/api/v1/notifications/* via /api/proxy/notifications/*) ---

  listInAppNotifications(params?: {
    unreadOnly?: boolean;
    page?: number;
    pageSize?: number;
  }): Promise<PaginatedInAppNotifications> {
    const query = new URLSearchParams();
    if (params?.unreadOnly) query.set("unread_only", "true");
    if (params?.page) query.set("page", String(params.page));
    if (params?.pageSize) query.set("page_size", String(params.pageSize));
    const qs = query.toString();
    return this.api.get<PaginatedInAppNotifications>(
      `/notifications/in-app${qs ? `?${qs}` : ""}`
    );
  }

  markNotificationRead(notificationId: string): Promise<InAppNotification> {
    return this.api.post<InAppNotification>(`/notifications/in-app/${notificationId}/read`);
  }

  // --- auth-service Account REST API (/realms/lokoon/account/* via /api/proxy/account-api/*) ---

  getIdpDevices(): Promise<IdpDevice[]> {
    return this.api.get<IdpDevice[]>("/account-api/sessions/devices");
  }

  getIdpSessions(): Promise<IdpSession[]> {
    return this.api.get<IdpSession[]>("/account-api/sessions");
  }

  terminateSession(sessionId: string): Promise<void> {
    return this.api.delete<void>(`/account-api/sessions/${encodeURIComponent(sessionId)}`);
  }

  terminateAllOtherSessions(): Promise<void> {
    return this.api.delete<void>("/account-api/sessions?current=false");
  }

  getIdpCredentials(): Promise<IdpCredentialContainer[]> {
    return this.api.get<IdpCredentialContainer[]>("/account-api/credentials");
  }

  deleteIdpCredential(credentialId: string): Promise<void> {
    return this.api.delete<void>(`/account-api/credentials/${encodeURIComponent(credentialId)}`);
  }

  /** Google, Apple, Microsoft, GitHub: set up here, and whether this account is linked. */
  getLinkedAccounts(): Promise<Array<{ provider: string; connected: boolean; linkedAs?: string | null }>> {
    return this.api.get("/account-api/linked-accounts");
  }

  unlinkAccount(provider: string): Promise<void> {
    return this.api.delete<void>(`/account-api/linked-accounts/${encodeURIComponent(provider)}`);
  }

  /** Passkey options for navigator.credentials.create() (via the SDK's createPasskey). */
  startPasskeySetup(currentPassword: string): Promise<{ options: PasskeyOptions; passkey_state: string }> {
    return this.api.post("/account-api/passkey", { current_password: currentPassword });
  }

  finishPasskeySetup(state: string, credential: unknown, label: string): Promise<void> {
    return this.api.post<void>("/account-api/passkey", { passkey_state: state, credential, label });
  }

  // Sign-in methods: each change needs the current password (a stolen token alone can't).

  changePassword(currentPassword: string, newPassword: string): Promise<void> {
    return this.api.post<void>("/account-api/password", {
      current_password: currentPassword,
      new_password: newPassword,
    });
  }

  startAuthenticatorSetup(currentPassword: string): Promise<{ secret: string; uri: string; qr_svg: string }> {
    return this.api.post("/account-api/totp", { current_password: currentPassword });
  }

  finishAuthenticatorSetup(
    currentPassword: string,
    secret: string,
    code: string
  ): Promise<{ recovery_codes: string[] }> {
    return this.api.post("/account-api/totp", { current_password: currentPassword, secret, code });
  }

  getSignInProfile(): Promise<{ phoneNumber?: string | null; phoneVerified?: boolean }> {
    return this.api.get("/account-api");
  }

  sendPhoneCode(currentPassword: string, phone: string): Promise<{ phone: string; expires_in: number }> {
    return this.api.post("/account-api/phone", { current_password: currentPassword, phone });
  }

  verifyPhone(phone: string, code: string): Promise<void> {
    return this.api.post<void>("/account-api/phone/verify", { phone, code });
  }

  removePhone(currentPassword: string): Promise<void> {
    return this.api.delete<void>("/account-api/phone", {
      body: JSON.stringify({ current_password: currentPassword }),
      headers: { "Content-Type": "application/json" },
    });
  }

  newRecoveryCodes(currentPassword: string): Promise<{ recovery_codes: string[] }> {
    return this.api.post("/account-api/recovery-codes", { current_password: currentPassword });
  }

  getConnectedApplications(): Promise<IdpApplication[]> {
    return this.api.get<IdpApplication[]>("/account-api/applications");
  }

  revokeApplicationConsent(clientId: string): Promise<void> {
    return this.api.delete<void>(
      `/account-api/applications/${encodeURIComponent(clientId)}/consent`
    );
  }

  // --- Organization Invitations (IAM API or self-service invitation endpoints) ---

  listPendingInvitations(): Promise<OrganizationInvitation[]> {
    return this.api.get<OrganizationInvitation[]>("/iam/organizations/invitations/mine");
  }

  respondToInvitation(
    invitationId: string,
    decision: "accept" | "decline"
  ): Promise<{ status: string }> {
    return this.api.post<{ status: string }>(
      `/iam/organizations/invitations/${encodeURIComponent(invitationId)}/${decision}`
    );
  }
}
