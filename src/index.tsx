import { VcFlowRequestWire } from "./vcApi";
import { bytesToHex } from "@noble/hashes/utils";
import type { Identity, SignIdentity } from "@icp-sdk/core/agent";
import { Actor, HttpAgent } from "@icp-sdk/core/agent";
import {
  AttributesIdentity,
  DelegationChain,
  DelegationIdentity,
  Ed25519KeyIdentity,
} from "@icp-sdk/core/identity";
import { Principal } from "@icp-sdk/core/principal";

import React, { useState } from "react";
import ReactDOM from "react-dom/client";

import { decodeJwt } from "jose";

import { authWithII, extractDelegation, Icrc3Attributes } from "./auth";
import { formatIcrc3Attributes } from "./icrc3";
import {
  mountSessionPanel,
  readStorageChoice,
  type SessionClientHandle,
} from "./sessionClient";
import {
  CALLBACK_PATH,
  decodeResults,
  encodeSnapshot,
  type FormSnapshot,
} from "./redirectFlow";

import "./main.css";

const signInBtn = document.getElementById("signinBtn") as HTMLButtonElement;
const whoamiBtn = document.getElementById("whoamiBtn") as HTMLButtonElement;
const updateAlternativeOriginsBtn = document.getElementById(
  "updateNewAlternativeOrigins",
) as HTMLButtonElement;
const updateAppMetadataBtn = document.getElementById(
  "updateNewAppMetadata",
) as HTMLButtonElement;
const openIiWindowBtn = document.getElementById(
  "openIiWindowBtn",
) as HTMLButtonElement;
const closeIiWindowBtn = document.getElementById(
  "closeIIWindowBtn",
) as HTMLButtonElement;
const invalidDataBtn = document.getElementById(
  "invalidDataBtn",
) as HTMLButtonElement;
const incompleteMessageBtn = document.getElementById(
  "incompleteMessageBtn",
) as HTMLButtonElement;
const validMessageBtn = document.getElementById(
  "validMessageBtn",
) as HTMLButtonElement;
const customMessageEl = document.getElementById(
  "customMessage",
) as HTMLInputElement;
const customMessageBtn = document.getElementById(
  "customMessageBtn",
) as HTMLButtonElement;
const messagesEl = document.getElementById("messages") as HTMLElement;
const hostUrlEl = document.getElementById("hostUrl") as HTMLInputElement;
const chatJoinBtn = document.getElementById("chatJoinBtn") as HTMLButtonElement;
const chatSendBtn = document.getElementById("chatSendBtn") as HTMLButtonElement;
const chatEditBtn = document.getElementById("chatEditBtn") as HTMLButtonElement;
const chatLeaveBtn = document.getElementById(
  "chatLeaveBtn",
) as HTMLButtonElement;
const chatClearBtn = document.getElementById(
  "chatClearBtn",
) as HTMLButtonElement;
const chatStateEl = document.getElementById("chatState") as HTMLElement;
const chatReadEl = document.getElementById("chatRead") as HTMLElement;
const chatSectionEl = document.getElementById("chat") as HTMLElement;
const chatTextEl = document.getElementById("chatText") as HTMLInputElement;
const chatRoomEl = document.getElementById("chatRoom") as HTMLPreElement;
const metricsWindowEl = document.getElementById(
  "metricsWindow",
) as HTMLSelectElement;
const metricsRefreshBtn = document.getElementById(
  "metricsRefreshBtn",
) as HTMLButtonElement;
const metricsSummaryEl = document.getElementById(
  "metricsSummary",
) as HTMLDivElement;
const metricsFunnelEl = document.getElementById(
  "metricsFunnel",
) as HTMLDivElement;
const whoAmIResponseEl = document.getElementById(
  "whoamiResponse",
) as HTMLDivElement;
const alternativeOriginsEl = document.getElementById(
  "alternativeOrigins",
) as HTMLDivElement;
const newAlternativeOriginsEl = document.getElementById(
  "newAlternativeOrigins",
) as HTMLInputElement;
const appMetadataEl = document.getElementById("appMetadata") as HTMLDivElement;
const newAppMetadataEl = document.getElementById(
  "newAppMetadata",
) as HTMLTextAreaElement;
const principalEl = document.getElementById("principal") as HTMLDivElement;
const authnMethodEl = document.querySelector(
  '[data-role="authn-method"]',
) as HTMLDivElement;
const delegationEl = document.getElementById("delegation") as HTMLPreElement;
const expirationEl = document.getElementById("expiration") as HTMLDivElement;
const iiUrlEl = document.getElementById("iiUrl") as HTMLInputElement;
const maxTimeToLiveEl = document.getElementById(
  "maxTimeToLive",
) as HTMLInputElement;
const derivationOriginEl = document.getElementById(
  "derivationOrigin",
) as HTMLInputElement;
const autoSelectionPrincipalEl = document.getElementById(
  "autoSelectionPrincipal",
) as HTMLInputElement;
const allowPinAuthenticationEl = document.getElementById(
  "allowPinAuthentication",
) as HTMLInputElement;
const useIcrc25El = document.getElementById("useIcrc25") as HTMLInputElement;
const useSessionEl = document.getElementById("useSession") as HTMLInputElement;
const askNotificationConsentEl = document.getElementById(
  "askNotificationConsent",
) as HTMLInputElement;
const transportEl = document.getElementById("transport") as HTMLSelectElement;
const icrc3NonceEl = document.getElementById("icrc3Nonce") as HTMLInputElement;
const requestAttributesEl = document.getElementById(
  "requestAttributes",
) as HTMLInputElement;
const icrc3AttributesEl = document.getElementById(
  "icrc3Attributes",
) as HTMLPreElement;
const icrc3AttributesDecodedEl = document.getElementById(
  "icrc3AttributesDecoded",
) as HTMLPreElement;
const sendAttributesBtn = document.getElementById(
  "sendAttributesBtn",
) as HTMLButtonElement;
const iiCanisterIdEl = document.getElementById(
  "iiCanisterId",
) as HTMLInputElement;
const canisterEchoedAttributesEl = document.getElementById(
  "canisterEchoedAttributes",
) as HTMLPreElement;
const canisterEchoedAttributesRawEl = document.getElementById(
  "canisterEchoedAttributesRaw",
) as HTMLPreElement;

let iiProtocolTestWindow: Window | undefined;

// The identity set by the authentication
let delegationIdentity: DelegationIdentity | undefined = undefined;
let sessionHandle: SessionClientHandle | undefined = undefined;
// Whether the identity this page holds came from the legacy protocol path, which
// creates no session. Anything else leaves the session as the record of being
// signed in, so a leftover identity here means nothing once it is gone.
let legacySignIn = false;

// The most recently received ICRC-3 attribute bundle, kept around so the
// "Send attributes to canister" button can wrap the delegation identity in
// `AttributesIdentity` and replay them against the test_app canister.
let latestIcrc3Attributes: Icrc3Attributes | undefined = undefined;

// The local, ephemeral key-pair
let localIdentity_: SignIdentity | undefined = undefined;

function getLocalIdentity(): SignIdentity {
  if (localIdentity_ === undefined) {
    localIdentity_ = Ed25519KeyIdentity.generate();
  }
  return localIdentity_;
}

const idlFactory = ({ IDL }: { IDL: any }) => {
  const HeaderField = IDL.Tuple(IDL.Text, IDL.Text);
  const HttpRequest = IDL.Record({
    url: IDL.Text,
    method: IDL.Text,
    body: IDL.Vec(IDL.Nat8),
    headers: IDL.Vec(HeaderField),
  });
  const HttpResponse = IDL.Record({
    body: IDL.Vec(IDL.Nat8),
    headers: IDL.Vec(HeaderField),
    status_code: IDL.Nat16,
  });
  const AlternativeOriginsMode = IDL.Variant({
    UncertifiedContent: IDL.Null,
    Redirect: IDL.Record({ location: IDL.Text }),
    CertifiedContent: IDL.Null,
  });
  const AppMetadataMode = IDL.Variant({
    Redirect: IDL.Record({ location: IDL.Text }),
    CertifiedContent: IDL.Null,
  });
  const CallerAttributes = IDL.Record({
    signer: IDL.Opt(IDL.Principal),
    data: IDL.Vec(IDL.Nat8),
  });
  const CountsIdl = IDL.Record({
    queued: IDL.Nat64,
    accepted: IDL.Nat64,
    received: IDL.Nat64,
    opened: IDL.Nat64,
    dropped: IDL.Nat64,
    deferred: IDL.Nat64,
    paused: IDL.Nat64,
  });
  const Bucket = IDL.Record({
    start: IDL.Nat64,
    counts: CountsIdl,
  });
  const Funnel = IDL.Record({ name: IDL.Text, counts: CountsIdl });
  const NotificationMetrics = IDL.Record({
    hours: IDL.Vec(Bucket),
    funnels: IDL.Vec(Funnel),
    backlog: IDL.Nat64,
    misconfigured: IDL.Opt(
      IDL.Record({
        why: IDL.Variant({
          Origin: IDL.Null,
          Sender: IDL.Null,
          NotAuthorizedSender: IDL.Null,
          NotListedFrontend: IDL.Null,
        }),
        since: IDL.Nat64,
      }),
    ),
  });
  const Room = IDL.Record({
    members: IDL.Vec(
      IDL.Record({ who: IDL.Principal, last_active: IDL.Nat64 }),
    ),
    messages: IDL.Vec(
      IDL.Record({
        from: IDL.Principal,
        text: IDL.Text,
        at: IDL.Nat64,
        sequence: IDL.Nat64,
      }),
    ),
    sent: IDL.Nat64,
  });
  return IDL.Service({
    http_request: IDL.Func([HttpRequest], [HttpResponse], ["query"]),
    update_alternative_origins: IDL.Func(
      [IDL.Text, AlternativeOriginsMode],
      [],
      [],
    ),
    update_app_metadata: IDL.Func([IDL.Text, AppMetadataMode], [], []),
    whoami: IDL.Func([], [IDL.Principal], ["query"]),
    caller_attributes: IDL.Func([], [CallerAttributes], []),
    chat_join: IDL.Func([], [IDL.Opt(IDL.Principal)], []),
    chat_leave: IDL.Func([], [], []),
    chat_clear: IDL.Func([], [], []),
    chat_seen: IDL.Func([], [], []),
    chat_edit: IDL.Func([IDL.Nat64, IDL.Text], [], []),
    chat_send: IDL.Func([IDL.Text], [], []),
    chat_room: IDL.Func([], [Room], ["query"]),
    update_notification_sender: IDL.Func([IDL.Opt(IDL.Principal)], [], []),
    resume_notifications: IDL.Func([], [], []),
    notification_metrics: IDL.Func([], [NotificationMetrics], ["query"]),
  });
};

const updateDelegationView = ({
  authnMethod,
  identity,
  icrc3Attributes,
}: {
  authnMethod?: string;
  identity: Identity;
  icrc3Attributes?: Icrc3Attributes;
}) => {
  principalEl.innerText = identity.getPrincipal().toText();

  if (authnMethod !== undefined) {
    authnMethodEl.innerText = authnMethod;
  }

  if (identity instanceof DelegationIdentity) {
    const delegation = identity.getDelegation();
    let jsonResult;
    try {
      // `toJSON` is failing due to `bytesToHex(delegation.publicKey)`
      // `bytesToHex` expects a Uint8Array and delegation.publicKey is a ArrayBuffer
      // jsonResult = delegation.toJSON();
      jsonResult = {
        delegations: delegation.delegations.map((signedDelegation) => {
          const { delegation, signature } = signedDelegation;
          const { targets } = delegation;
          return {
            delegation: {
              expiration: delegation.expiration.toString(16),
              pubkey: bytesToHex(delegation.pubkey),
              ...(targets && {
                targets: targets.map((t) => t.toHex()),
              }),
            },
            signature: bytesToHex(new Uint8Array(signature)),
          };
        }),
        publicKey: bytesToHex(new Uint8Array(delegation.publicKey)),
      };
    } catch (error) {
      console.error("toJSON error:", error);
      jsonResult = {
        error: "toJSON failed",
        message: error instanceof Error ? error.message : String(error),
      };
    }

    delegationEl.innerText = JSON.stringify(jsonResult, undefined, 2);

    // cannot use Math.min, as we deal with bigint here
    const nextExpiration = identity
      .getDelegation()
      .delegations.map((d) => d.delegation.expiration)
      .reduce((current, next) => (next < current ? next : current));
    expirationEl.innerText = (
      nextExpiration -
      BigInt(Date.now()) * BigInt(1000_000)
    ).toString();

    // Display certified attributes if available.
    // Stashed so the canister round-trip button can consume it.
    latestIcrc3Attributes = icrc3Attributes;
    canisterEchoedAttributesEl.innerText = "";
    if (icrc3Attributes !== undefined) {
      icrc3AttributesEl.innerText = JSON.stringify({
        // @ts-ignore Not known in TS types yet but supported in all browsers
        data: icrc3Attributes.data.toBase64(),
        // @ts-ignore Not known in TS types yet but supported in all browsers
        signature: icrc3Attributes.signature.toBase64(),
      });
      try {
        icrc3AttributesDecodedEl.innerText = formatIcrc3Attributes(
          icrc3Attributes.data,
        );
      } catch (err) {
        icrc3AttributesDecodedEl.innerText = `Failed to decode: ${
          err instanceof Error ? err.message : String(err)
        }`;
      }
    } else {
      icrc3AttributesEl.innerText = "";
      icrc3AttributesDecodedEl.innerText = "";
    }
  } else {
    delegationEl.innerText = "Current identity is not a DelegationIdentity";
    expirationEl.innerText = "N/A";
  }

  void showChatRoom();
};

const updateAlternativeOriginsView = async () => {
  const response = await fetch("/.well-known/ii-alternative-origins");
  alternativeOriginsEl.innerText = await response.text();
};

const updateAppMetadataView = async () => {
  const response = await fetch("/.well-known/ii-app-metadata", {
    redirect: "manual",
  });
  // Reported as a byte count rather than as the document itself: the documents
  // under test include control characters, unbalanced bidi isolates and 8 KiB
  // payloads, none of which survive a round trip through `innerText` intact
  // enough for a test to match on. Nothing is served at this path until
  // `update_app_metadata` is called, and a redirect is opaque to `fetch` under
  // `redirect: "manual"`, so both of those are reported as themselves.
  appMetadataEl.innerText =
    response.type === "opaqueredirect"
      ? "<redirect>"
      : response.status === 200
        ? `served: ${(await response.blob()).size} bytes`
        : `<not served: HTTP ${response.status}>`;
};

function addMessageElement({
  message,
  ty,
}: {
  message: unknown;
  ty: "received" | "sent";
}) {
  const messageContainer = document.createElement("div");
  messageContainer.classList.add("postMessage");
  const messageTitle = document.createElement("div");
  messageTitle.classList.add("postMessage-title");
  const messageContent = document.createElement("div");
  messageContent.innerText = JSON.stringify(message, (_, v) =>
    typeof v === "bigint" ? v.toString() : v,
  );
  if (ty === "received") {
    messageTitle.innerText = "Message Received";
    messageContainer.classList.add("received");
  } else {
    messageTitle.innerText = "Message Sent";
    messageContainer.classList.add("sent");
  }
  messageContainer.appendChild(messageTitle);
  messageContainer.appendChild(messageContent);
  messagesEl.appendChild(messageContainer);
}

window.addEventListener("message", (event) => {
  if (!event.source || event.source !== iiProtocolTestWindow) {
    return;
  }

  addMessageElement({ message: event.data, ty: "received" });

  if (event?.data?.kind !== "authorize-client-success") {
    return;
  }

  const delegations = event.data.delegations.map(extractDelegation);
  const delegationChain = DelegationChain.fromDelegations(
    delegations,
    event.data.userPublicKey.buffer,
  );
  updateDelegationView({
    identity: DelegationIdentity.fromDelegation(
      getLocalIdentity(),
      delegationChain,
    ),
  });
});

const readCanisterId = (): string => {
  const canIdEl = document.querySelector("[data-canister-id]") as HTMLElement;
  return canIdEl.dataset.canisterId!;
};

// Not entirely reliable, it fails on Android
function isTgInAppBrowser() {
  if (typeof window === "undefined") return false;

  // Telegram's webview bridge in mobile apps (Android & iOS)
  const hasBridge =
    typeof (window as any).TelegramWebviewProxy === "object" ||
    typeof (window as any).TelegramWebviewProxyProto === "object";

  // Useful but not guaranteed on iOS; often present on Android
  const ua = navigator.userAgent || "";
  const hasUA = /\bTelegram(?:Android|-Android)?\b/i.test(ua);

  return hasBridge || hasUA;
}

const fromBase64 = (value: string): Uint8Array =>
  // @ts-ignore Uint8Array.fromBase64 is supported in all target browsers
  Uint8Array.fromBase64(value);

// The redirect transport navigates the tab away and back, resetting the homepage
// form to its defaults on the return leg. The full form is carried with the
// flow: the homepage snapshots every sign-in control into the callback query,
// the callback journals it via `memoize` (so it survives II's own redirect) and
// hands it back in the result hash, and the homepage restores it here.
type FormControl = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

const formControls = (): FormControl[] =>
  Array.from(
    document.querySelectorAll<FormControl>(
      "input[id], select[id], textarea[id]",
    ),
  );

const isToggle = (el: FormControl): el is HTMLInputElement =>
  el instanceof HTMLInputElement &&
  (el.type === "checkbox" || el.type === "radio");

const serializeForm = (): FormSnapshot => {
  const form: FormSnapshot = {};
  for (const el of formControls()) {
    form[el.id] = isToggle(el) ? el.checked : el.value;
  }
  return form;
};

const restoreForm = (form: FormSnapshot): void => {
  for (const el of formControls()) {
    const value = form[el.id];
    if (value === undefined) {
      continue;
    }
    if (isToggle(el)) {
      el.checked = value === true;
    } else {
      el.value = String(value);
    }
  }
};

// On the return leg of a redirect sign-in, the callback page hands results back
// in the hash. Recover the identity from the persisted session (as any redirect
// relying party would) and render, reusing the same view as the window flow.
/**
 * Restores the form from a redirect return, and reports what still needs the
 * session client. The identity is read separately because the client is built
 * from the form this restores, so it does not exist yet.
 */
const restoreRedirectResultIfPresent = ():
  | { attributes?: { data: string; signature: string } }
  | undefined => {
  const results = decodeResults(window.location.hash);
  if (results === undefined) {
    return undefined;
  }
  // Drop the hash so a reload doesn't re-render stale results.
  window.history.replaceState(
    null,
    "",
    window.location.pathname + window.location.search,
  );
  // Put the form back the way the user left it, from the snapshot the callback
  // journaled and handed back — even on error, so the failed attempt is visible.
  if (results.form !== undefined) {
    restoreForm(results.form);
  }
  if (results.error !== undefined) {
    showError(results.error);
    return undefined;
  }
  return { attributes: results.attributes };
};

const showNotificationConsent = (granted: boolean | undefined): void => {
  const readout = document.getElementById("notificationConsent");
  if (readout === null || granted === undefined) {
    return;
  }
  readout.innerText = granted ? "yes" : "no";
};

const resumeNotifications = (granted: boolean | undefined): void => {
  if (granted !== true) {
    return;
  }
  void testAppActor()
    .then((actor) => actor.resume_notifications())
    .catch(() => undefined);
};

const renderRedirectIdentity = async (
  handle: SessionClientHandle,
  results: { attributes?: { data: string; signature: string } },
) => {
  const identity = await handle.client.getIdentity();
  if (identity instanceof DelegationIdentity) {
    delegationIdentity = identity;
  }
  updateDelegationView({
    identity,
    icrc3Attributes:
      results.attributes !== undefined
        ? {
            data: fromBase64(results.attributes.data),
            signature: fromBase64(results.attributes.signature),
          }
        : undefined,
  });
  if (askNotificationConsentEl.checked) {
    const { granted } = await handle.client.requestNotificationConsent();
    showNotificationConsent(granted);
    resumeNotifications(granted);
  }
};

const init = async () => {
  // The form is restored first: the session client is built from it, and a
  // redirect return carries the values the outbound load was configured with.
  const redirect = restoreRedirectResultIfPresent();

  // The panel owns the client, and rebuilds it when anything it is built from
  // changes, so the page reads the current one from here rather than holding one.
  const { log } = mountSessionPanel({
    readProvider: () => ({
      authorizeUrl: iiUrlEl.value,
      canisterId: iiCanisterIdEl.value.trim(),
      // What the page is set to, so the panel's own client and the silent
      // re-auth client are both built with it rather than falling back to the
      // window transport.
      transport: transportEl.value === "redirect" ? "redirect" : "window",
      derivationOrigin:
        derivationOriginEl.value !== "" ? derivationOriginEl.value : undefined,
      // The host field is what the rest of this page calls, and off mainnet the
      // root key has to be fetched or every certificate fails verification.
      agentOptions: {
        host: hostUrlEl.value !== "" ? hostUrlEl.value : undefined,
        shouldFetchRootKey: true,
      },
    }),
    onClient: (handle) => {
      sessionHandle = handle;
    },
    appIdentity: () => (legacySignIn ? delegationIdentity : undefined),
    onNotificationConsent: resumeNotifications,
  });
  log("page loaded, session client built");
  if (redirect !== undefined && sessionHandle !== undefined) {
    await renderRedirectIdentity(sessionHandle, redirect);
  }

  const userAgentElement = document.getElementById("userAgent") as HTMLElement;
  userAgentElement.innerText = navigator.userAgent;
  const isTelegramElement = document.getElementById(
    "isTelegram",
  ) as HTMLElement;
  isTelegramElement.innerText = isTgInAppBrowser() ? "Yes" : "No";
  signInBtn.onclick = async () => {
    // Redirect transport: hand the inputs to the callback page, which runs the
    // ICRC-167 flow on load and returns the results here (see below). Nothing
    // else on this page runs — the tab navigates away.
    if (transportEl.value === "redirect") {
      // The callback page signs in through AuthClient, which is session-based;
      // the ICRC-34 path needs a postMessage channel of its own. Saying so beats
      // handing back a session the box asked not to have.
      if (!useSessionEl.checked) {
        showError(
          "The redirect transport signs in through a session. Uncheck it only with the window transport, which is where the ICRC-34 path runs.",
        );
        return;
      }
      // Hand the whole form to the callback, which derives the flow inputs from
      // it. Nothing else on this page runs — the tab navigates away.
      window.location.assign(
        `${CALLBACK_PATH}?${encodeSnapshot(serializeForm())}`,
      );
      return;
    }

    // Blank leaves the provider's own default, the same as the idle bound below
    // and as the redirect path does with this field.
    const maxTimeToLive_ = BigInt(maxTimeToLiveEl.value);
    const maxTimeToLive =
      maxTimeToLive_ > BigInt(0) ? maxTimeToLive_ : undefined;
    // The panel owns this one, since it is a property of the session rather than
    // of this form. Blank leaves the provider's own default.
    const maxIdleMinutes = Number(readStorageChoice().maxIdleMinutes);
    const maxTimeToIdle =
      Number.isFinite(maxIdleMinutes) && maxIdleMinutes > 0
        ? BigInt(Math.floor(maxIdleMinutes)) * BigInt(60_000_000_000)
        : undefined;
    const derivationOrigin =
      derivationOriginEl.value !== "" ? derivationOriginEl.value : undefined;
    const autoSelectionPrincipal =
      autoSelectionPrincipalEl.value !== ""
        ? autoSelectionPrincipalEl.value
        : undefined;

    const allowPinAuthentication = allowPinAuthenticationEl.checked
      ? undefined
      : false;

    try {
      if (sessionHandle === undefined) {
        showError("the session client is not ready");
        return;
      }
      if (
        askNotificationConsentEl.checked &&
        !(useIcrc25El.checked && useSessionEl.checked)
      ) {
        showError(
          "Asking to notify needs ICRC-25 and a session. The legacy transport carries one request under a fixed id, and the ICRC-34 path closes its channel as soon as the delegation arrives.",
        );
        return;
      }
      legacySignIn = !useIcrc25El.checked;
      const result = await authWithII({
        url: iiUrlEl.value,
        authClient: sessionHandle.client,
        maxTimeToLive,
        maxTimeToIdle,
        derivationOrigin,
        allowPinAuthentication,
        sessionIdentity: getLocalIdentity(),
        autoSelectionPrincipal,
        useIcrc25: useIcrc25El.checked,
        useSession: useSessionEl.checked,
        icrc3Nonce:
          icrc3NonceEl.value.trim() !== ""
            ? // @ts-ignore Not known in TS types yet but supported in all browsers
              Uint8Array.fromBase64(icrc3NonceEl.value.trim())
            : undefined,
        requestAttributes: requestAttributesEl.value
          .split("\n")
          .map((s) => s.trim())
          .filter((s) => s.length > 0),
        askNotificationConsent: askNotificationConsentEl.checked,
      });
      delegationIdentity = result.identity;
      showNotificationConsent(result.notificationConsent);
      resumeNotifications(result.notificationConsent);
      // `signIn` mints, but the identity can be replaced straight after by a
      // reconcile that holds nothing, and the only other trigger is the page
      // coming back to the foreground. Ask for one now instead.
      const settled = await sessionHandle.client.getIdentity();
      const mintable = settled as { refresh?: () => Promise<void> };
      if (typeof mintable.refresh === "function") {
        await mintable.refresh().catch(() => undefined);
      }
      updateDelegationView({
        identity: delegationIdentity,
        authnMethod: result.authnMethod,
        icrc3Attributes: result.icrc3Attributes,
      });
    } catch (e) {
      showError(describeError(e));
    }
  };

  openIiWindowBtn.onclick = () => {
    // Open a new window with the IDP provider.
    if (iiProtocolTestWindow === undefined) {
      iiProtocolTestWindow =
        window.open(iiUrlEl.value + "#authorize", "iiWindow") ?? undefined;
    }
  };

  closeIiWindowBtn.onclick = () => {
    if (iiProtocolTestWindow) {
      iiProtocolTestWindow.close();
      iiProtocolTestWindow = undefined;
    }
  };

  invalidDataBtn.onclick = () => {
    if (!iiProtocolTestWindow) {
      alert("Open II tab first");
      return;
    }
    const invalidData = "some invalid data";
    addMessageElement({ message: invalidData, ty: "sent" });
    iiProtocolTestWindow.postMessage(invalidData, iiUrlEl.value);
  };

  incompleteMessageBtn.onclick = () => {
    if (!iiProtocolTestWindow) {
      alert("Open II tab first");
      return;
    }
    const incompleteMessage = { kind: "authorize-client" };
    addMessageElement({ message: incompleteMessage, ty: "sent" });
    iiProtocolTestWindow.postMessage(incompleteMessage, iiUrlEl.value);
  };

  validMessageBtn.onclick = () => {
    if (!iiProtocolTestWindow) {
      alert("Open II tab first");
      return;
    }
    let derivationOrigin =
      derivationOriginEl.value !== "" ? derivationOriginEl.value : undefined;
    let maxTimeToLive =
      BigInt(maxTimeToLiveEl.value) > BigInt(0)
        ? BigInt(maxTimeToLiveEl.value)
        : undefined;
    const validMessage = {
      kind: "authorize-client",
      sessionPublicKey: new Uint8Array(
        getLocalIdentity().getPublicKey().toDer(),
      ),
      derivationOrigin,
      maxTimeToLive,
    };
    addMessageElement({ message: validMessage, ty: "sent" });
    iiProtocolTestWindow.postMessage(validMessage, iiUrlEl.value);
  };

  customMessageBtn.onclick = () => {
    if (!iiProtocolTestWindow) {
      alert("Open II tab first");
      return;
    }
    let message = JSON.parse(customMessageEl.value);
    addMessageElement({ message, ty: "sent" });
    iiProtocolTestWindow.postMessage(message, iiUrlEl.value);
  };

  updateAlternativeOriginsBtn.onclick = async () => {
    const canisterId = Principal.fromText(readCanisterId());
    const httpAgent = await HttpAgent.create({
      host: hostUrlEl.value,
      shouldFetchRootKey: true,
    });
    const actor = Actor.createActor(idlFactory, {
      agent: httpAgent,
      canisterId,
    });
    const modeSelection = (
      document.querySelector(
        'input[name="alternativeOriginsMode"]:checked',
      ) as HTMLInputElement
    ).value;
    let mode:
      | { Redirect: { location: string } }
      | { CertifiedContent: null }
      | { UncertifiedContent: null } = { CertifiedContent: null };
    if (modeSelection === "uncertified") {
      mode = { UncertifiedContent: null };
    } else if (modeSelection === "redirect") {
      let location = (
        document.getElementById("redirectLocation") as HTMLInputElement
      ).value;
      mode = { Redirect: { location: location } };
    }
    await actor.update_alternative_origins(newAlternativeOriginsEl.value, mode);
    await updateAlternativeOriginsView();
  };

  updateAppMetadataBtn.onclick = async () => {
    const canisterId = Principal.fromText(readCanisterId());
    const httpAgent = await HttpAgent.create({
      host: hostUrlEl.value,
      shouldFetchRootKey: true,
    });
    const actor = Actor.createActor(idlFactory, {
      agent: httpAgent,
      canisterId,
    });
    const modeSelection = (
      document.querySelector(
        'input[name="appMetadataMode"]:checked',
      ) as HTMLInputElement
    ).value;
    let mode: { Redirect: { location: string } } | { CertifiedContent: null } =
      { CertifiedContent: null };
    if (modeSelection === "redirect") {
      const location = (
        document.getElementById(
          "appMetadataRedirectLocation",
        ) as HTMLInputElement
      ).value;
      mode = { Redirect: { location } };
    }
    await actor.update_app_metadata(newAppMetadataEl.value, mode);
    await updateAppMetadataView();
  };

  await updateAlternativeOriginsView();
  await updateAppMetadataView();
  // The room is read as the page loads so its state line is right from the
  // start; a page opened without a canister id to read it from is not.
  await showChatRoom().catch(() => undefined);
};

window.addEventListener("DOMContentLoaded", init);

sendAttributesBtn.addEventListener("click", async () => {
  if (delegationIdentity === undefined) {
    showError("Sign in first");
    return;
  }
  if (latestIcrc3Attributes === undefined) {
    showError("No ICRC-3 attribute bundle from the last sign-in");
    return;
  }
  const iiCanisterIdText = iiCanisterIdEl.value.trim();
  if (iiCanisterIdText === "") {
    showError("Set the II canister id (signer) first");
    return;
  }

  const canisterId = Principal.fromText(readCanisterId());
  const inner = await currentIdentity();
  if (inner === undefined) {
    showError("Sign in first");
    return;
  }
  const identity = new AttributesIdentity({
    inner,
    attributes: latestIcrc3Attributes,
    signer: { canisterId: Principal.fromText(iiCanisterIdText) },
  });
  const agent = await HttpAgent.create({
    host: hostUrlEl.value,
    identity,
    shouldFetchRootKey: true,
  });
  const actor = Actor.createActor(idlFactory, { agent, canisterId });

  canisterEchoedAttributesEl.innerText = "Loading...";
  canisterEchoedAttributesRawEl.innerText = "";
  try {
    const response = (await actor.caller_attributes()) as {
      signer: [] | [Principal];
      data: Uint8Array | number[];
    };
    const data =
      response.data instanceof Uint8Array
        ? response.data
        : new Uint8Array(response.data);
    canisterEchoedAttributesRawEl.innerText = JSON.stringify({
      signer: response.signer.length === 0 ? null : response.signer[0].toText(),
      // @ts-ignore Not known in TS types yet but supported in all browsers
      data: data.toBase64(),
    });
    const formatted = formatIcrc3Attributes(data);
    const signerText =
      response.signer.length === 0 ? "(none)" : response.signer[0].toText();
    canisterEchoedAttributesEl.innerText = `signer: ${signerText}\n${formatted}`;
  } catch (err) {
    canisterEchoedAttributesEl.innerText = `Failed: ${
      err instanceof Error ? err.message : String(err)
    }`;
  }
});

whoamiBtn.addEventListener("click", async () => {
  const canisterId = Principal.fromText(readCanisterId());
  const agent = await HttpAgent.create({
    host: hostUrlEl.value,
    identity: await currentIdentity(),
    shouldFetchRootKey: true,
  });
  const actor = Actor.createActor(idlFactory, {
    agent,
    canisterId,
  });

  whoAmIResponseEl.innerText = "Loading...";

  actor
    .whoami()
    .then((principal: any) => {
      whoAmIResponseEl.innerText = principal.toText();
    })
    .catch((err) => {
      console.error("Failed to fetch whoami", err);
    });
});

/**
 * The identity to make calls with. `delegationIdentity` is only set by a sign-in
 * that happened in this tab, so a second tab of the origin would otherwise call
 * anonymously despite holding the session.
 */
const currentIdentity = async (): Promise<Identity | undefined> => {
  if (sessionHandle !== undefined) {
    const fromClient = await sessionHandle.client.getIdentity();
    if (!fromClient.getPrincipal().isAnonymous()) {
      return fromClient;
    }
  }
  return legacySignIn ? delegationIdentity : undefined;
};

const showError = (err: string) => {
  alert(err);
};

/// The Internet Identity a test is driven against is the one in the II
/// canister id box, so the canister is told before it sends anything.
const pointNotificationsAtII = async (actor: any) => {
  const id = iiCanisterIdEl.value.trim();
  await actor.update_notification_sender(
    id === "" ? [] : [Principal.fromText(id)],
  );
};

const testAppActor = async () => {
  const agent = await HttpAgent.create({
    host: hostUrlEl.value,
    identity: await currentIdentity(),
    shouldFetchRootKey: true,
  });
  return Actor.createActor(idlFactory, {
    agent,
    canisterId: Principal.fromText(readCanisterId()),
  });
};

let chatJoined = false;
let chatSending = false;
let chatOnScreen = false;
/// The caller's newest message, which is the one an edit rewrites.
let chatMine: bigint | undefined;
/// The newest message this identity has been told it has read.
let chatSeenAt: bigint | undefined;

/// Reading the room is having it in front of you: the section on screen, in a
/// tab you are looking at.
const chatIsBeingRead = (): boolean =>
  chatJoined && chatOnScreen && document.visibilityState === "visible";

/// A call takes a couple of seconds, and the button is the only place that
/// shows it: it says what it is doing and refuses a second press meanwhile.
const whileBusy = async (
  button: HTMLButtonElement,
  label: string,
  run: () => Promise<void>,
): Promise<void> => {
  const was = button.innerText;
  button.innerText = label;
  button.disabled = true;
  try {
    await run();
  } finally {
    button.innerText = was;
    button.disabled = false;
  }
};

/// There is nothing to send until a member has typed something, and a send in
/// flight says so — it takes a couple of seconds, and the button is the only
/// place that shows it. An edit needs a message of the caller's own to rewrite.
const updateSendState = () => {
  const typed = chatTextEl.value.trim() !== "";
  chatSendBtn.innerText = chatSending ? "Sending…" : "Send";
  chatSendBtn.disabled = chatSending || !chatJoined || !typed;
  chatEditBtn.disabled = chatSending || !typed || chatMine === undefined;
};

/// Whether this identity is in the room decides what it can do there: only a
/// member can send, and only a member is notified of what others send.
const showChatRoom = async (notice?: string) => {
  const actor = await testAppActor();
  const room: any = await actor.chat_room();
  const identity = await currentIdentity();
  const mine = identity?.getPrincipal().toText();
  const joined =
    mine !== undefined &&
    room.members.some((member: any) => member.who.toText() === mine);

  chatStateEl.innerText =
    mine === undefined
      ? "Signed out — sign in to join"
      : joined
        ? `Joined as ${mine}`
        : "Not joined — join to send and to be notified";
  // `hidden` is only the UA stylesheet's `display: none`, which this page's own
  // `button` rule outranks, so the display is set here.
  chatJoinBtn.style.display = joined ? "none" : "";
  chatJoinBtn.disabled = mine === undefined;
  chatLeaveBtn.style.display = joined ? "" : "none";
  chatTextEl.disabled = !joined;
  chatJoined = joined;
  updateSendState();

  chatMine = room.messages
    .filter((message: any) => message.from.toText() === mine)
    .at(-1)?.sequence as bigint | undefined;

  const newest = room.messages.at(-1)?.at as bigint | undefined;
  if (chatIsBeingRead() && newest !== undefined && newest !== chatSeenAt) {
    chatSeenAt = newest;
    await actor.chat_seen();
    chatReadEl.innerText = `Read up to ${new Date(
      Number(newest / BigInt(1_000_000)),
    ).toLocaleTimeString()} — notifications cleared`;
  }

  const members = room.members
    .map(
      (member: any) =>
        `${member.who.toText()}${
          member.who.toText() === mine ? " (you)" : ""
        } (last active ${member.last_active})`,
    )
    .join("\n");
  const messages = room.messages
    .map((message: any) => `${message.from.toText()}: ${message.text}`)
    .join("\n");
  const heading = notice === undefined ? "" : `${notice}\n\n`;
  chatRoomEl.innerText = `${heading}${room.members.length} member(s)\n${members}\n\n${messages}`;
};

chatJoinBtn.addEventListener("click", async () => {
  await whileBusy(chatJoinBtn, "Joining…", async () => {
    const actor = await testAppActor();
    await pointNotificationsAtII(actor);
    const evicted: any = await actor.chat_join();
    await showChatRoom(
      evicted.length > 0 ? `evicted ${evicted[0].toText()}` : undefined,
    );
  });
});

chatClearBtn.addEventListener("click", async () => {
  await whileBusy(chatClearBtn, "Clearing…", async () => {
    const actor = await testAppActor();
    await actor.chat_clear();
    await showChatRoom();
  });
});

chatLeaveBtn.addEventListener("click", async () => {
  await whileBusy(chatLeaveBtn, "Leaving…", async () => {
    const actor = await testAppActor();
    await actor.chat_leave();
    await showChatRoom();
  });
});

chatSendBtn.addEventListener("click", async () => {
  chatSending = true;
  updateSendState();
  try {
    const actor = await testAppActor();
    await actor.chat_send(chatTextEl.value.trim());
    chatTextEl.value = "";
    await showChatRoom();
  } finally {
    chatSending = false;
    updateSendState();
  }
});

chatEditBtn.addEventListener("click", async () => {
  const sequence = chatMine;
  if (sequence === undefined) {
    return;
  }
  await whileBusy(chatEditBtn, "Editing…", async () => {
    const actor = await testAppActor();
    await actor.chat_edit(sequence, chatTextEl.value.trim());
    chatTextEl.value = "";
    await showChatRoom();
  });
  updateSendState();
});

chatTextEl.addEventListener("input", updateSendState);

// Nothing tells the page that someone else has sent something, so it asks.
setInterval(() => void showChatRoom().catch(() => undefined), 5_000);

// Coming into view, or coming back to the tab, is reading the room: ask at once
// rather than at the next poll.
new IntersectionObserver(
  (entries) => {
    chatOnScreen = entries.some((entry) => entry.isIntersecting);
    void showChatRoom().catch(() => undefined);
  },
  { threshold: 0.2 },
).observe(chatSectionEl);

document.addEventListener("visibilitychange", () => {
  void showChatRoom().catch(() => undefined);
});

chatTextEl.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !chatSendBtn.disabled) {
    chatSendBtn.click();
  }
});

/// The stages a notification passes through, in order. Everything else a
/// bucket counts is either delay or loss, and reads beneath the funnel.
const STAGES = [
  ["queued", "send()"],
  ["accepted", "accepted"],
  ["received", "received"],
  ["opened", "opened"],
] as const;

interface Counts {
  queued: bigint;
  accepted: bigint;
  received: bigint;
  opened: bigint;
  dropped: bigint;
  deferred: bigint;
  paused: bigint;
}

const add = (into: Counts, from: Counts): Counts => ({
  queued: into.queued + from.queued,
  accepted: into.accepted + from.accepted,
  received: into.received + from.received,
  opened: into.opened + from.opened,
  dropped: into.dropped + from.dropped,
  deferred: into.deferred + from.deferred,
  paused: into.paused + from.paused,
});

const NOTHING: Counts = {
  queued: BigInt(0),
  accepted: BigInt(0),
  received: BigInt(0),
  opened: BigInt(0),
  dropped: BigInt(0),
  deferred: BigInt(0),
  paused: BigInt(0),
};

const share = (count: bigint, of: bigint): number =>
  of === BigInt(0) ? 0 : (Number(count) / Number(of)) * 100;

const rate = (value: number): string => `${value.toFixed(1)}%`;

/// A window still taking notifications says so rather than reporting its gaps
/// as losses: what is still moving has not been lost yet.
const funnelHtml = (
  counts: Counts,
  settled: boolean,
  title: string,
): string => {
  const entered = counts.queued;
  const moving =
    counts.queued - counts.received - counts.dropped > BigInt(0)
      ? counts.queued - counts.received - counts.dropped
      : BigInt(0);

  const rows = STAGES.map(([field, label], stage) => {
    const count = counts[field];
    const of = share(count, entered);
    const lost = stage === 0 ? undefined : counts[STAGES[stage - 1][0]] - count;
    const drop =
      settled && lost !== undefined && lost > BigInt(0)
        ? `<span style="color: #a33">&darr; ${lost}</span>`
        : "";
    return `<div style="display: flex; align-items: center; gap: 0.5em; font-family: monospace">
      <span style="width: 6em">${label}</span>
      <span style="width: 3em; text-align: right">${count}</span>
      <span style="background: #5b5bd6; height: 0.9em; width: ${Math.max(of, 0.5)}%"></span>
      <span>${rate(of)}</span>
      ${drop}
    </div>`;
  }).join("");

  const note = settled
    ? ""
    : `<p style="font-family: monospace">${moving} still moving · ${counts.deferred} deferral(s)</p>`;

  return `<p><strong>${title}</strong> · conversion ${rate(share(counts.opened, entered))}${settled ? "" : " so far"}</p>${rows}${note}`;
};

const showMetrics = async () => {
  const actor = await testAppActor();
  const metrics: any = await actor.notification_metrics();

  const hours = Number(metricsWindowEl.value);
  // The page targets ES2019, so no BigInt literals.
  const hour = BigInt(3_600_000_000_000);
  const now = BigInt(Date.now()) * BigInt(1_000_000);
  const cutoff = now - BigInt(hours) * hour;
  const buckets = metrics.hours.filter((bucket: any) => bucket.start >= cutoff);
  const current = now - (now % hour);

  const counts = buckets
    .map((bucket: any) => bucket.counts as Counts)
    .reduce(add, NOTHING);
  // Everything but the hour that is still taking notifications has settled,
  // near enough: a notification lives as long as the window its app gave it.
  const settled = !buckets.some((bucket: any) => bucket.start >= current);

  const funnels = (metrics.funnels as { name: string; counts: Counts }[])
    .map((funnel) => funnelHtml(funnel.counts, true, `funnel ${funnel.name}`))
    .join("");

  metricsFunnelEl.innerHTML =
    funnelHtml(counts, settled, `last ${hours}h`) + funnels;

  const misconfigured =
    metrics.misconfigured.length > 0
      ? `, misconfigured: ${Object.keys(metrics.misconfigured[0].why)[0]}`
      : "";
  metricsSummaryEl.innerText = `backlog ${metrics.backlog}, ${buckets.length} hour(s) with traffic, ${counts.paused} paused send(s)${misconfigured}`;
};

metricsRefreshBtn.addEventListener("click", () => {
  void showMetrics();
});
metricsWindowEl.addEventListener("change", () => {
  void showMetrics();
});

/// `JSON.stringify` renders an Error as `{}`, so a real failure used to read as
/// no failure at all. Name the error, and keep whatever a non-Error carries.
const describeError = (error: unknown): string => {
  if (error instanceof Error) {
    return error.stack ?? `${error.name}: ${error.message}`;
  }
  try {
    return JSON.stringify(error) ?? String(error);
  } catch {
    return String(error);
  }
};

/* The various kinds of specs the issuer canister can issue */
const credentialSpecs = {
  employee: {
    credentialType: "VerifiedEmployee",
    arguments: { employerName: "DFINITY Foundation" },
  },
  grad: {
    credentialType: "UniversityDegreeCredential",
    arguments: { institutionName: "DFINITY College of Engineering" },
  },
  adult: {
    credentialType: "VerifiedAdult",
    arguments: { minAge: 18 },
  },
} as const;

type CredType = keyof typeof credentialSpecs;

/* The latest opts picked by the user. A global, because the flow is very much async */
let latestOpts:
  | undefined
  | {
      issuerOrigin: string;
      issuerCanisterId: string;
      derivationOrigin?: string;
      credTy: CredType;
      flowId: number;
      win: Window;
    };

/* Callback for setting the latest received presentation. Set by React when it boots. */
let setLatestPresentation: (pres: {
  alias: string;
  credential: string;
}) => void = (_) => {
  /* */
};

/* Handler for an II message telling us the window is ready */
function handleFlowReady(evnt: MessageEvent) {
  if (evnt.data?.method !== "vc-flow-ready") {
    return;
  }

  const opts = latestOpts;

  if (opts === undefined) {
    return showError(
      "Unexpected: received OK from IDP but this test app is not ready",
    );
  }

  const principal = principalEl.innerText;
  if (principal === "") {
    return showError("Principal is not set, please authenticate");
  }

  try {
    Principal.fromText(principal) satisfies Principal;
  } catch {
    return showError(`"${principal}" is not a principal`);
  }

  const req: VcFlowRequestWire = {
    id: opts.flowId.toString(),
    jsonrpc: "2.0",
    method: "request_credential",
    params: {
      issuer: {
        origin: opts.issuerOrigin,
        canisterId: opts.issuerCanisterId,
      },
      credentialSpec: credentialSpecs[opts.credTy],
      credentialSubject: principal,
      derivationOrigin: opts.derivationOrigin,
    },
  };

  // register a handler for the "done" message, kickstart the flow and then
  // unregister ourselves
  try {
    window.addEventListener("message", handleFlowFinished);
    evnt.source?.postMessage(req, { targetOrigin: evnt.origin });
  } finally {
    window.removeEventListener("message", handleFlowReady);
  }
}

function handleFlowFinished(evnt: MessageEvent) {
  if (latestOpts === undefined) {
    // no inflight requests, so we don't expect a response.
    return;
  }

  if (evnt.data?.id.toString() !== latestOpts.flowId.toString()) {
    // If this is not a response to a flow we started, ignore it
    return;
  }

  try {
    // Make the presentation presentable
    const verifiablePresentation = evnt.data?.result?.verifiablePresentation;
    if (verifiablePresentation === undefined) {
      return showError("No presentation");
    }

    const ver = decodeJwt(verifiablePresentation) as any;
    const creds = ver.vp.verifiableCredential;
    const [alias, credential] = creds.map((cred: string) =>
      JSON.stringify(decodeJwt(cred), null, 2),
    );

    setLatestPresentation({ alias, credential });
    latestOpts?.win.close();
  } finally {
    window.removeEventListener("message", handleFlowFinished);
  }
}

const App = () => {
  // The URL used for connecting to the issuer
  const [issuerUrl, setIssuerUrl] = useState<string>(
    "http://issuer.localhost:5173",
  );

  const [issuerCanisterId, setIssuerCanisterId] = useState<string>("");

  // Alternative origin for the RP, if any
  const [derivationOrigin, setDerivationOrigin] = useState<string>("");

  // Continuously incrementing flow IDs used in the JSON RPC messages
  const [nextFlowId, setNextFlowId] = useState(0);

  // Latest presentation generated by a VC flow
  const [latestPresentation, setLatestPresentation_] = useState<
    undefined | { alias: string; credential: string }
  >(undefined);
  setLatestPresentation = setLatestPresentation_;

  // Kickstart the VC flow
  const startVcFlow = (credTy: CredType) => {
    const urlRaw = iiUrlEl.value;

    const urlParsed = new URL(urlRaw);
    urlParsed.pathname = "vc-flow/";

    const iiWindow = window.open(urlParsed.toString());
    if (iiWindow === undefined || iiWindow === null) {
      return showError("Could not open window");
    }

    const flowId = nextFlowId;
    setNextFlowId(flowId + 1);

    latestOpts = {
      flowId,
      credTy,
      issuerOrigin: new URL(issuerUrl).origin,
      issuerCanisterId,
      derivationOrigin: derivationOrigin !== "" ? derivationOrigin : undefined,
      win: iiWindow,
    };

    window.addEventListener("message", handleFlowReady);
  };

  return (
    <>
      <h1>Verifiable Credentials</h1>
      <label>
        Issuer URL:
        <input
          data-role="issuer-url"
          type="text"
          value={issuerUrl}
          onChange={(evt) => setIssuerUrl(evt.target.value)}
        />
      </label>
      <label>
        Issuer canister Id:
        <input
          data-role="issuer-canister-id"
          type="text"
          value={issuerCanisterId}
          onChange={(evt) => setIssuerCanisterId(evt.target.value)}
        />
      </label>
      <label>
        Alternative Derivation Origin:
        <input
          data-role="derivation-origin-rp"
          type="text"
          placeholder="(use default)"
          onChange={(evt) => setDerivationOrigin(evt.target.value)}
        />
      </label>

      <button
        data-action="verify-employee"
        onClick={() => startVcFlow("employee")}
      >
        Verify Employee Credential
      </button>
      <button data-action="verify-grad" onClick={() => startVcFlow("grad")}>
        Verify Graduate Credential
      </button>
      <button data-action="verify-adult" onClick={() => startVcFlow("adult")}>
        Verify Adult Person Credential
      </button>

      {latestPresentation && (
        <>
          <pre data-role="presentation-alias">{latestPresentation.alias}</pre>
          <pre data-role="presentation-credential">
            {latestPresentation.credential}
          </pre>
        </>
      )}
    </>
  );
};

ReactDOM.createRoot(document.getElementById("root-vc-flow")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
