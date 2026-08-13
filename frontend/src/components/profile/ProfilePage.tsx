// src/components/profile/ProfilePage.tsx
// Entry point for the profile view. Deliberately has NO import of
// @azure/msal-react or @azure/msal-browser: in LOCAL_MODE it renders a
// placeholder directly, otherwise it React.lazy()-loads MsalProfilePage —
// the same split authProvider.tsx uses for MsalAuthProvider — so LOCAL_MODE
// never downloads MSAL and useMsal() is never called outside a provider.

import { lazy, Suspense } from "react";
import { isLocal } from "../../auth/isLocal";
import { UserIcon } from "../ui/icons";

const MsalProfilePage = lazy(() => import("./MsalProfilePage"));

function ProfileFallback() {
  return <div className="px-6 py-16 text-center text-sm text-muted">Loading profile…</div>;
}

export function ProfilePage() {
  if (isLocal) {
    return (
      <div className="mx-auto max-w-2xl px-6 py-16 text-center">
        <div className="mx-auto mb-4 grid h-12 w-12 place-items-center rounded-xl bg-primary/12 text-primary ring-1 ring-primary/25">
          <UserIcon width={22} height={22} />
        </div>
        <h1 className="text-lg font-semibold text-fg">Local dev mode</h1>
        <p className="mt-2 text-sm text-muted">
          Local dev mode — no Entra session; nothing to decode. Account details, roles, and tokens are
          only available when running against a real Entra ID tenant.
        </p>
      </div>
    );
  }

  return (
    <Suspense fallback={<ProfileFallback />}>
      <MsalProfilePage />
    </Suspense>
  );
}
