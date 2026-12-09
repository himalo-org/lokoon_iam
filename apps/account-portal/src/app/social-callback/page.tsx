"use client";

import { useEffect } from "react";
import { completeSocialPopup } from "@himalo-org/auth-sdk";

/** Only the provider's sign-in popup opens this: it hands the answer to the portal and closes. */
export default function SocialCallback() {
  useEffect(() => completeSocialPopup(), []);
  return <p className="p-6 text-sm text-slate-600">Finishing sign-in…</p>;
}
