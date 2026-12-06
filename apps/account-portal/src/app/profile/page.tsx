"use client";

import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useAccountAuth } from "@/components/providers";
import { parseOptimisticLockConflict } from "@/lib/api-client";
import {
  type NotificationPreferencesFormValues,
  notificationPreferencesSchema,
  type PrivacyPreferencesFormValues,
  privacyPreferencesSchema,
  type ProfileUpdateFormValues,
  profileUpdateSchema,
} from "@/lib/schemas";
import { extractErrorMessage } from "@/lib/utils";

export default function ProfilePage() {
  const { api } = useAccountAuth();
  const queryClient = useQueryClient();
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const profileQuery = useQuery({
    queryKey: ["account", "me"],
    queryFn: () => api.getMe(),
  });

  const prefsQuery = useQuery({
    queryKey: ["account", "preferences"],
    queryFn: () => api.getMyPreferences(),
  });

  const profileForm = useForm<ProfileUpdateFormValues>({
    resolver: zodResolver(profileUpdateSchema),
    defaultValues: {
      profile_version: 1,
      full_name: "",
      username: "",
      display_name: "",
      preferred_language: "en",
      timezone: "UTC",
      avatar_url: "",
      phone_number: "",
      bio: "",
      city: "",
      country_code: "",
    },
  });

  const notifForm = useForm<NotificationPreferencesFormValues>({
    resolver: zodResolver(notificationPreferencesSchema),
    defaultValues: {
      email_enabled: true,
      in_app_enabled: true,
      security_alerts: true,
      organization_invites: true,
      product_updates: false,
    },
  });

  const privacyForm = useForm<PrivacyPreferencesFormValues>({
    resolver: zodResolver(privacyPreferencesSchema),
    defaultValues: {
      analytics_opt_in: false,
      directory_visible: true,
      personalized_recommendations: false,
    },
  });

  useEffect(() => {
    const p = profileQuery.data;
    if (!p) return;
    const lang = p.preferred_language;
    const safeLang =
      lang === "en" || lang === "ne" || lang === "fr" || lang === "es" || lang === "de" || lang === "ja"
        ? lang
        : "en";
    profileForm.reset({
      profile_version: p.profile_version,
      full_name: p.full_name ?? "",
      username: p.username ?? "",
      display_name: p.display_name ?? "",
      preferred_language: safeLang,
      timezone: p.timezone ?? "UTC",
      avatar_url: p.avatar_url ?? "",
      phone_number: p.phone_number ?? "",
      bio: p.bio ?? "",
      city: p.city ?? "",
      country_code: p.country_code ?? "",
    });
  }, [profileQuery.data, profileForm]);

  useEffect(() => {
    const prefs = prefsQuery.data;
    if (!prefs) return;
    notifForm.reset({
      email_enabled: Boolean(prefs.notification_preferences?.email_enabled ?? true),
      in_app_enabled: Boolean(prefs.notification_preferences?.in_app_enabled ?? true),
      security_alerts: Boolean(prefs.notification_preferences?.security_alerts ?? true),
      organization_invites: Boolean(prefs.notification_preferences?.organization_invites ?? true),
      product_updates: Boolean(prefs.notification_preferences?.product_updates ?? false),
    });
    privacyForm.reset({
      analytics_opt_in: Boolean(prefs.privacy_preferences?.analytics_opt_in ?? false),
      directory_visible: Boolean(prefs.privacy_preferences?.directory_visible ?? true),
      personalized_recommendations: Boolean(
        prefs.privacy_preferences?.personalized_recommendations ?? false
      ),
    });
  }, [prefsQuery.data, notifForm, privacyForm]);

  const updateProfileMutation = useMutation({
    mutationFn: (values: ProfileUpdateFormValues) => api.updateMe(values),
    onSuccess: (updated) => {
      setErrorMessage(null);
      setStatusMessage("Profile updated successfully.");
      queryClient.setQueryData(["account", "me"], updated);
      void queryClient.invalidateQueries({ queryKey: ["account", "preferences"] });
    },
    onError: (err) => {
      const conflict = parseOptimisticLockConflict(err);
      if (conflict) {
        setErrorMessage(
          `Version conflict (expected ${conflict.expected_version}, actual ${conflict.actual_version}). Refreshing latest profile.`
        );
        void queryClient.invalidateQueries({ queryKey: ["account", "me"] });
        return;
      }
      setErrorMessage(extractErrorMessage(err));
    },
  });

  const updateNotifMutation = useMutation({
    mutationFn: (values: NotificationPreferencesFormValues) =>
      api.updateNotificationPreferences(prefsQuery.data?.profile_version ?? 1, values),
    onSuccess: (updated) => {
      setErrorMessage(null);
      setStatusMessage("Notification preferences saved.");
      queryClient.setQueryData(["account", "preferences"], updated);
      void queryClient.invalidateQueries({ queryKey: ["account", "me"] });
    },
    onError: (err) => setErrorMessage(extractErrorMessage(err)),
  });

  const updatePrivacyMutation = useMutation({
    mutationFn: (values: PrivacyPreferencesFormValues) =>
      api.updatePrivacyPreferences(prefsQuery.data?.profile_version ?? 1, values),
    onSuccess: (updated) => {
      setErrorMessage(null);
      setStatusMessage("Privacy preferences saved.");
      queryClient.setQueryData(["account", "preferences"], updated);
      void queryClient.invalidateQueries({ queryKey: ["account", "me"] });
    },
    onError: (err) => setErrorMessage(extractErrorMessage(err)),
  });

  if (profileQuery.isLoading) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-6 text-sm text-slate-500">
        Loading profile...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {statusMessage && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
          {statusMessage}
        </div>
      )}
      {errorMessage && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {errorMessage}
        </div>
      )}

      <form
        onSubmit={profileForm.handleSubmit((values) => updateProfileMutation.mutate(values))}
        className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <div className="flex items-center justify-between">
          <h1 className="text-lg font-semibold text-slate-900">Personal Profile</h1>
          <span className="text-xs text-slate-500">
            Version {profileForm.watch("profile_version")}
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label className="block text-sm font-medium text-slate-700" htmlFor="full_name">
              Full Name
            </label>
            <input
              id="full_name"
              {...profileForm.register("full_name")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
            {profileForm.formState.errors.full_name && (
              <p className="mt-1 text-xs text-rose-600">
                {profileForm.formState.errors.full_name.message}
              </p>
            )}
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700" htmlFor="username">
              Username
            </label>
            <input
              id="username"
              {...profileForm.register("username")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
            {profileForm.formState.errors.username && (
              <p className="mt-1 text-xs text-rose-600">
                {profileForm.formState.errors.username.message}
              </p>
            )}
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700" htmlFor="display_name">
              Display Name
            </label>
            <input
              id="display_name"
              {...profileForm.register("display_name")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700" htmlFor="phone_number">
              Phone Number
            </label>
            <input
              id="phone_number"
              {...profileForm.register("phone_number")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700" htmlFor="preferred_language">
              Preferred Language
            </label>
            <select
              id="preferred_language"
              {...profileForm.register("preferred_language")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            >
              <option value="en">English (en)</option>
              <option value="ne">Nepali (ne)</option>
              <option value="fr">French (fr)</option>
              <option value="es">Spanish (es)</option>
              <option value="de">German (de)</option>
              <option value="ja">Japanese (ja)</option>
            </select>
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700" htmlFor="timezone">
              Timezone
            </label>
            <input
              id="timezone"
              {...profileForm.register("timezone")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700" htmlFor="city">
              City
            </label>
            <input
              id="city"
              {...profileForm.register("city")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700" htmlFor="country_code">
              Country Code (ISO-2)
            </label>
            <input
              id="country_code"
              {...profileForm.register("country_code")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>

          <div className="sm:col-span-2">
            <label className="block text-sm font-medium text-slate-700" htmlFor="avatar_url">
              Avatar URL
            </label>
            <input
              id="avatar_url"
              {...profileForm.register("avatar_url")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>

          <div className="sm:col-span-2">
            <label className="block text-sm font-medium text-slate-700" htmlFor="bio">
              Bio
            </label>
            <textarea
              id="bio"
              rows={3}
              {...profileForm.register("bio")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
        </div>

        <div className="mt-5 flex justify-end">
          <button
            type="submit"
            disabled={updateProfileMutation.isPending}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            {updateProfileMutation.isPending ? "Saving..." : "Save Profile"}
          </button>
        </div>
      </form>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <form
          onSubmit={notifForm.handleSubmit((values) => updateNotifMutation.mutate(values))}
          className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
        >
          <h2 className="text-base font-semibold text-slate-900">Notification Preferences</h2>
          <div className="mt-4 space-y-3 text-sm">
            {(
              [
                ["email_enabled", "Email notifications"],
                ["in_app_enabled", "In-app notifications"],
                ["security_alerts", "Critical security alerts"],
                ["organization_invites", "Organization invitations"],
                ["product_updates", "Product announcements"],
              ] as const
            ).map(([field, label]) => (
              <label key={field} className="flex items-center justify-between gap-3">
                <span className="text-slate-700">{label}</span>
                <input type="checkbox" {...notifForm.register(field)} className="h-4 w-4" />
              </label>
            ))}
          </div>
          <div className="mt-5 flex justify-end">
            <button
              type="submit"
              disabled={updateNotifMutation.isPending}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Save Notification Preferences
            </button>
          </div>
        </form>

        <form
          onSubmit={privacyForm.handleSubmit((values) => updatePrivacyMutation.mutate(values))}
          className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
        >
          <h2 className="text-base font-semibold text-slate-900">Privacy Preferences</h2>
          <div className="mt-4 space-y-3 text-sm">
            {(
              [
                ["directory_visible", "Visible in organization directory"],
                ["analytics_opt_in", "Usage analytics opt-in"],
                ["personalized_recommendations", "Personalized recommendations"],
              ] as const
            ).map(([field, label]) => (
              <label key={field} className="flex items-center justify-between gap-3">
                <span className="text-slate-700">{label}</span>
                <input type="checkbox" {...privacyForm.register(field)} className="h-4 w-4" />
              </label>
            ))}
          </div>
          <div className="mt-5 flex justify-end">
            <button
              type="submit"
              disabled={updatePrivacyMutation.isPending}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Save Privacy Preferences
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
