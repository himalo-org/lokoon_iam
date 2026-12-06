import { ApiError, LokoonApiClient, LokoonAuthClient } from "@himalo-org/auth-sdk";
import { getPortalAuthConfig } from "./auth-config";
import type {
  ConsentRecord,
  DeleteAccountResponse,
  InAppNotification,
  KeycloakApplication,
  KeycloakCredentialContainer,
  KeycloakDevice,
  KeycloakLinkedAccount,
  KeycloakSession,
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

  // --- Keycloak Account REST API (/realms/lokoon/account/* via /api/proxy/keycloak-account/*) ---

  getKeycloakDevices(): Promise<KeycloakDevice[]> {
    return this.api.get<KeycloakDevice[]>("/keycloak-account/sessions/devices");
  }

  getKeycloakSessions(): Promise<KeycloakSession[]> {
    return this.api.get<KeycloakSession[]>("/keycloak-account/sessions");
  }

  terminateSession(sessionId: string): Promise<void> {
    return this.api.delete<void>(`/keycloak-account/sessions/${encodeURIComponent(sessionId)}`);
  }

  terminateAllOtherSessions(): Promise<void> {
    return this.api.delete<void>("/keycloak-account/sessions?current=false");
  }

  getKeycloakCredentials(): Promise<KeycloakCredentialContainer[]> {
    return this.api.get<KeycloakCredentialContainer[]>("/keycloak-account/credentials");
  }

  deleteKeycloakCredential(credentialId: string): Promise<void> {
    return this.api.delete<void>(`/keycloak-account/credentials/${encodeURIComponent(credentialId)}`);
  }

  getLinkedAccounts(): Promise<KeycloakLinkedAccount[]> {
    return this.api.get<KeycloakLinkedAccount[]>("/keycloak-account/linked-accounts");
  }

  unlinkSocialAccount(providerAlias: string): Promise<void> {
    return this.api.delete<void>(
      `/keycloak-account/linked-accounts/${encodeURIComponent(providerAlias)}`
    );
  }

  getConnectedApplications(): Promise<KeycloakApplication[]> {
    return this.api.get<KeycloakApplication[]>("/keycloak-account/applications");
  }

  revokeApplicationConsent(clientId: string): Promise<void> {
    return this.api.delete<void>(
      `/keycloak-account/applications/${encodeURIComponent(clientId)}/consent`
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
