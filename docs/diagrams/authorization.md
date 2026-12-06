# Authorization Diagrams — Lokoon IAM

## 1. Hybrid RBAC + ABAC Request Evaluation Pipeline

```mermaid
flowchart TD
    REQ["Incoming Request + Bearer Access Token"] --> HDR["NGINX Strips Untrusted X-User-* Headers"]
    HDR --> JWT["lokoon-auth-sdk Validates JWT\n(RS256/ES256, JWKS, iss, aud, exp, nbf, typ!=ID)"]
    JWT -->|Invalid| R401["401 Unauthorized"]
    JWT -->|Valid| REALM{"Platform Realm Role Check\n(super_admin .. user)"}
    REALM --> PROD{"Product Client Role / Scope Check\n(events.* or places.*)"}
    PROD -->|Missing Role/Scope| R403A["403 Forbidden (insufficient_role)"]
    PROD -->|Satisfied| ORG{"Organization / Resource Scope?\n(organization.owner .. viewer)"}
    ORG -->|Not Org-Scoped| MFA
    ORG -->|Org-Scoped| ABAC["Evaluate ABAC Attributes:\n1. Active org membership\n2. User status == active\n3. Resource ownership / org_id match\n4. Verified status if required"]
    ABAC -->|Denied| R403B["403 Forbidden (policy_denied)"]
    ABAC -->|Allowed| MFA{"Privileged Operation?"}
    MFA -->|No| EXEC["Execute Handler + Emit Audit"]
    MFA -->|Yes| STEP{"auth_time <= 300s?"}
    STEP -->|Stale| R403C["403 Forbidden (mfa_required)"]
    STEP -->|Fresh| EXEC
```

## 2. Role Hierarchy & Scope Matrix

```mermaid
flowchart LR
    subgraph Platform["Realm Roles"]
        SA["super_admin"]
        PA["platform_admin"]
        SEC["security_admin"]
        IA["iam_admin"]
        SUP["support_admin"]
        AUD["auditor"]
        DEV["developer"]
        USR["user"]
    end

    subgraph Events["Events Client Roles"]
        EA["events.admin"]
        EM["events.manager"]
        EMO["events.moderator"]
        EO["events.organizer"]
        EF["events.finance"]
        EC["events.checkin_staff"]
        ES["events.support"]
        EAT["events.attendee"]
    end

    subgraph Places["Places Client Roles"]
        PLA["places.admin"]
        PLM["places.manager"]
        PLE["places.editor"]
        PLMO["places.moderator"]
        PLO["places.owner"]
        PLC["places.contributor"]
        PLT["places.traveler"]
    end

    subgraph Org["Organization Roles"]
        OO["organization.owner"]
        OA["organization.admin"]
        OM["organization.manager"]
        OF["organization.finance"]
        OE["organization.editor"]
        OS["organization.staff"]
        OMB["organization.member"]
        OV["organization.viewer"]
    end
```
