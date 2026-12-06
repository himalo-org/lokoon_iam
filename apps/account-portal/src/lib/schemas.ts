import { z } from "zod";

const optionalHttpUrl = z
  .string()
  .trim()
  .max(1024, "URL must be at most 1024 characters")
  .refine(
    (val) => {
      if (val === "") return true;
      try {
        const parsed = new URL(val);
        return parsed.protocol === "https:" || parsed.protocol === "http:";
      } catch {
        return false;
      }
    },
    { message: "Must be a valid http:// or https:// URL" }
  );

export const profileUpdateSchema = z.object({
  profile_version: z.number().int().min(1),
  full_name: z
    .string()
    .trim()
    .min(2, "Full name must be at least 2 characters")
    .max(255, "Full name must be at most 255 characters"),
  username: z
    .string()
    .trim()
    .min(2, "Username must be at least 2 characters")
    .max(150, "Username must be at most 150 characters")
    .regex(/^[a-zA-Z0-9._-]+$/, "Username may only contain letters, numbers, dots, underscores, and hyphens"),
  display_name: z
    .string()
    .trim()
    .max(150, "Display name must be at most 150 characters")
    .optional()
    .or(z.literal("")),
  preferred_language: z.enum(["en", "ne", "fr", "es", "de", "ja"], {
    error: "Please select a supported language",
  }),
  timezone: z.string().trim().min(1, "Timezone is required").max(64),
  avatar_url: optionalHttpUrl.optional().or(z.literal("")),
  phone_number: z
    .string()
    .trim()
    .max(32, "Phone number must be at most 32 characters")
    .refine((val) => val === "" || /^\+?[0-9\s()-]{7,20}$/.test(val), {
      message: "Enter a valid phone number (e.g. +9779800000000)",
    })
    .optional()
    .or(z.literal("")),
  bio: z.string().trim().max(2000, "Bio must be at most 2000 characters").optional().or(z.literal("")),
  city: z.string().trim().max(120).optional().or(z.literal("")),
  country_code: z
    .string()
    .trim()
    .max(8)
    .refine((val) => val === "" || /^[A-Za-z]{2,3}$/.test(val), {
      message: "Use a 2-letter ISO country code (e.g. NP, US)",
    })
    .optional()
    .or(z.literal("")),
});

export type ProfileUpdateFormValues = z.infer<typeof profileUpdateSchema>;

export const notificationPreferencesSchema = z.object({
  email_enabled: z.boolean(),
  in_app_enabled: z.boolean(),
  security_alerts: z.boolean(),
  organization_invites: z.boolean(),
  product_updates: z.boolean(),
});

export type NotificationPreferencesFormValues = z.infer<typeof notificationPreferencesSchema>;

export const privacyPreferencesSchema = z.object({
  analytics_opt_in: z.boolean(),
  directory_visible: z.boolean(),
  personalized_recommendations: z.boolean(),
});

export type PrivacyPreferencesFormValues = z.infer<typeof privacyPreferencesSchema>;

export const DELETE_CONFIRMATION_PHRASE = "DELETE MY ACCOUNT";

export const deleteAccountSchema = z.object({
  confirmationPhrase: z
    .string()
    .trim()
    .refine((val) => val === DELETE_CONFIRMATION_PHRASE, {
      message: `Type "${DELETE_CONFIRMATION_PHRASE}" exactly to confirm`,
    }),
  reason: z.string().trim().max(500, "Reason must be at most 500 characters").optional(),
  acknowledgeIrreversible: z.literal(true, {
    error: "You must acknowledge that account deletion is irreversible",
  }),
});

export type DeleteAccountFormValues = z.infer<typeof deleteAccountSchema>;

export const phoneVerificationSchema = z.object({
  phone_number: z
    .string()
    .trim()
    .regex(/^\+?[0-9\s()-]{7,20}$/, "Enter a valid phone number including country code"),
});

export type PhoneVerificationFormValues = z.infer<typeof phoneVerificationSchema>;
