export interface NotificationPreferences {
  email_enabled: boolean;
  in_app_enabled: boolean;
  security_alerts: boolean;
  organization_invites: boolean;
  product_updates: boolean;
  [key: string]: unknown;
}

export interface PrivacyPreferences {
  analytics_opt_in: boolean;
  directory_visible: boolean;
  personalized_recommendations: boolean;
  [key: string]: unknown;
}

export interface UserProfile {
  global_user_id: string;
  keycloak_user_id?: string | null;
  username?: string | null;
  display_name?: string | null;
  avatar_url?: string | null;
  status: string;
  primary_organization_id?: string | null;
  realm_roles: string[];
  profile_version: number;
  full_name?: string | null;
  first_name?: string | null;
  last_name?: string | null;
  bio?: string | null;
  cover_url?: string | null;
  email?: string | null;
  email_verified?: boolean | null;
  preferred_language?: string | null;
  timezone?: string | null;
  country_code?: string | null;
  city?: string | null;
  website_url?: string | null;
  mfa_enabled?: boolean | null;
  tags?: string[] | null;
  preferences?: Record<string, unknown> | null;
  created_at?: string | null;
  updated_at?: string | null;
  last_login_at?: string | null;
  phone_number?: string | null;
  phone_verified?: boolean | null;
  account_status_reason?: string | null;
  verified_factors?: string[] | null;
  verified_at?: string | null;
  notification_preferences?: Partial<NotificationPreferences> | null;
  privacy_preferences?: Partial<PrivacyPreferences> | null;
  custom_attributes?: Record<string, unknown> | null;
  deleted_at?: string | null;
}

export interface UserPreferences {
  global_user_id: string;
  profile_version: number;
  preferred_language: string;
  timezone: string;
  preferences: Record<string, unknown>;
  notification_preferences: Partial<NotificationPreferences>;
  privacy_preferences: Partial<PrivacyPreferences>;
  updated_at: string;
}

export interface ConsentRecord {
  id: string;
  user_id: string;
  consent_type: string;
  consent_version: string;
  granted: boolean;
  granted_at: string;
  revoked_at?: string | null;
  source: string;
  created_at: string;
}

export interface ExternalIdentityExport {
  provider: string;
  provider_subject: string;
  linked_at: string;
  verified: boolean;
}

export interface OrganizationMembership {
  organization_id: string;
  organization_slug: string;
  organization_name: string;
  primary_role: string;
  roles: string[];
  permissions: string[];
  status: string;
  joined_at?: string | null;
}

export interface PermissionsExport {
  organization_id?: string | null;
  service_scope: string;
  realm_roles: string[];
  client_roles: string[];
  organization_roles: string[];
  effective_permissions: string[];
}

export interface PersonalDataExport {
  exported_at: string;
  export_version: string;
  profile: UserProfile;
  external_identities: ExternalIdentityExport[];
  consents: ConsentRecord[];
  organization_memberships: OrganizationMembership[];
  permissions: PermissionsExport[];
}

export interface DeleteAccountResponse {
  global_user_id: string;
  status: string;
  deletion_mode: string;
  deletion_requested_at: string;
  deleted_at: string;
  anonymized_at?: string | null;
  profile_version: number;
}

export interface InAppNotification {
  id: string;
  user_id: string;
  title: string;
  body: string;
  category: string;
  template_key?: string | null;
  correlation_id?: string | null;
  extra_metadata: Record<string, unknown>;
  read_at?: string | null;
  created_at: string;
}

export interface PaginatedInAppNotifications {
  items: InAppNotification[];
  total: number;
  unread_count: number;
  page: number;
  page_size: number;
  has_next: boolean;
}

export interface KeycloakSessionClient {
  clientId: string;
  clientName?: string;
  userConsentRequired?: boolean;
  inUse?: boolean;
  offlineAccess?: boolean;
}

export interface KeycloakSession {
  id: string;
  ipAddress: string;
  started: number;
  lastAccess: number;
  expires: number;
  clients: KeycloakSessionClient[];
  browser?: string;
  current?: boolean;
}

export interface KeycloakDevice {
  id?: string;
  os?: string;
  osVersion?: string;
  browser?: string;
  device?: string;
  lastAccess?: number;
  current?: boolean;
  ipAddress?: string;
  sessions?: KeycloakSession[];
  mobile?: boolean;
}

export interface KeycloakCredentialMetadata {
  id: string;
  type: string;
  userLabel?: string;
  createdDate?: number;
  credentialData?: string;
}

export interface KeycloakCredentialContainer {
  type: string;
  category: string;
  displayName?: string;
  helptext?: string;
  iconCssClass?: string;
  createAction?: string;
  updateAction?: string;
  removeable?: boolean;
  userCredentialMetadatas: Array<{
    credential: KeycloakCredentialMetadata;
  }>;
}

export interface KeycloakLinkedAccount {
  providerAlias: string;
  providerName: string;
  displayName: string;
  linkedUsername?: string;
  social: boolean;
  connected: boolean;
  guiOrder?: string;
}

export interface KeycloakApplication {
  clientId: string;
  clientName?: string;
  description?: string;
  effectiveUrl?: string;
  inUse: boolean;
  offlineAccess: boolean;
  userConsentRequired: boolean;
  consent?: {
    grantedScopes: Array<{ id: string; name: string; displayText?: string }>;
    createdDate?: number;
    lastUpdatedDate?: number;
  };
  logoUri?: string;
  tosUri?: string;
  policyUri?: string;
}

export interface OrganizationInvitation {
  id: string;
  organization_id: string;
  organization_name?: string;
  organization_slug?: string;
  email: string;
  roles: string[];
  status: "pending" | "accepted" | "declined" | "revoked" | "expired";
  expires_at: string;
  created_at: string;
}

export interface ActivityEvent {
  id: string;
  timestamp: string;
  category: "authentication" | "credentials" | "sessions" | "privacy" | "profile";
  title: string;
  description: string;
  status: "success" | "warning" | "info";
  source: string;
  metadata?: Record<string, string>;
}
