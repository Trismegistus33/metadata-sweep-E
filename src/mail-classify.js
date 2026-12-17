// ==========================================================================
// EVIL MAIL — classify
// Parameters, header values and attachment strings become findings with a
// reason attached. Nothing here fetches, renders or trusts a value; the raw
// string is kept out of every returned object and can only be asked for again
// through reveal(), out loud, with a confirm.
// ==========================================================================
const EvilClassify = (() => {
  "use strict";

  // Severity is about what a stranger could do with the value, not about how
  // alarming the parameter name sounds. A "state" that says "enabled" is not a
  // CSRF token, and a "key" that says "sort" is not an API key. The packs below
  // encode the capability, and the evidence in the value can lower it.
  const SEV = Object.freeze({ critical: 0, high: 1, medium: 2, low: 3, info: 4 });
  const SEV_ORDER = Object.freeze(["critical", "high", "medium", "low", "info"]);
  const rank = (s) => (s in SEV ? SEV[s] : 9);
  const worse = (a, b) => (rank(a) <= rank(b) ? a : b);
  const stepDown = (severity, steps = 1) => SEV_ORDER[Math.min(SEV_ORDER.length - 1, rank(severity) + steps)];

  // A capability is a short, honest sentence for the summary. "can log in" is
  // useful; "sensitive token" is not.
  const CAP = Object.freeze({
    login: "can log in",
    act: "can act as the account",
    spend: "can spend",
    download: "can download files",
    write: "can change data",
    delete: "can delete data",
    mail: "can change mail settings",
    unsubscribe: "can unsubscribe the recipient",
    redirect: "can send the recipient elsewhere",
    identify: "can identify a person",
    locate: "can locate a person",
    track: "can follow the recipient",
    correlate: "can correlate activity",
    execute: "can run something on the recipient's machine",
    callout: "can call out to a third party",
    replay: "can replay a request",
  });

  const capList = (...xs) => Object.freeze(xs.filter(Boolean));

  // A parameter name is split on punctuation and camelCase before it is
  // compared with anything. That is what keeps "tokenizer" away from "token"
  // and "keyboard" away from "key": the segment has to be the whole word.
  const splitName = (name) => {
    const original = String(name === null || name === undefined ? "" : name);
    const camel = original
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2");
    const lower = EvilShared.lower(camel).trim();
    const flat = EvilShared.lower(original).trim();
    const segs = lower.split(/[^a-z0-9]+/).filter(Boolean);
    return { flat, lower, segs, joined: segs.join("") };
  };

  // Names that mean something in a form or a cache, not in a login flow. The
  // list is deliberately small: every entry is a false positive someone would
  // otherwise have to explain in a report.
  const SAFE_EXACT = new Set([
    "tokenizer", "tokenize", "tokenization", "token_type", "token_endpoint", "token_uri", "token_count", "token_limit", "token_length",
    "stateful", "statement", "estate", "state_code", "state_name", "state_province", "state_abbr", "state_id", "state_type",
    "keyboard", "keyboard_layout", "key_code", "key_name", "key_type", "key_size", "key_length", "key_format", "key_version",
    "key_alias", "key_usage", "key_spec", "key_id", "keyid", "public_key", "publickey", "sort_key", "sortkey", "cache_key",
    "cachekey", "primary_key", "primarykey", "foreign_key", "foreignkey", "partition_key", "partitionkey", "row_key", "rowkey",
    "map_key", "mapkey", "order_key", "group_key", "join_key", "shard_key", "dedupe_key", "idempotency_key", "routing_key",
    "lookup_key", "access_key_id", "awsaccesskeyid", "author", "authority", "authors", "authorship",
    "zip_code", "zipcode", "postal_code", "postalcode", "country_code", "countrycode", "area_code", "areacode", "dial_code",
    "currency_code", "language_code", "status_code", "statuscode", "error_code", "errorcode", "reason_code", "response_code",
    "http_code", "exit_code", "source_code", "promo_code", "promocode", "coupon_code", "discount_code", "voucher_code",
    "naics_code", "sic_code", "mcc_code", "iso_code", "geo_code", "timezone_code", "http_status", "status_text",
    "login_count", "login_type", "login_required", "login_hint", "magic_number", "magic_bytes", "magic_word", "magic_type",
    "ticket_count", "ticket_type", "ticket_status", "ticket_id", "ticket_number", "secret_name", "secret_type", "secret_version",
    "secret_arn", "password_policy", "password_length", "password_min_length", "password_rules", "password_requirements",
    "password_strength", "password_hint", "pwd_policy", "pwd_length", "jwt_alg", "jwt_algorithm", "jwt_type", "otp_length",
    "otp_type", "otp_required", "nonce_length", "nonce_type", "hmac_alg", "hmac_algorithm", "signature_algorithm",
    "signature_type", "signature_version", "signature_method", "sig_alg", "sig_algorithm",
    "page_token", "next_page_token", "next_token", "continuation_token", "cursor_token", "sync_token", "delta_token",
    "pagination_token", "scroll_token", "search_after", "page_cursor", "cursor",
    "tax_return", "return_type", "return_status", "return_code", "return_count", "return_reason", "return_value",
    "next_id", "next_cursor", "next_step", "target_id", "target_type", "target_name", "target_value", "target_language",
    "dest_id", "dest_type", "callback_id", "callback_type", "callback_name",
    "image_url", "img_url", "avatar_url", "photo_url", "thumb_url", "thumbnail_url", "icon_url", "logo_url", "css_url",
    "script_url", "src_url", "video_url", "audio_url", "media_url", "asset_url", "static_url", "font_url", "sprite_url",
    "background_url", "poster_url", "profile_image_url", "favicon_url", "manifest_url",
    "filename", "file_name", "hostname", "host_name", "domain_name", "field_name", "fieldname", "param_name", "paramname",
    "column_name", "columnname", "table_name", "tablename", "metric_name", "metricname", "event_name", "eventname",
    "product_name", "productname", "service_name", "servicename", "app_name", "appname", "method_name", "methodname",
    "class_name", "classname", "function_name", "functionname", "tag_name", "tagname", "brand_name", "model_name",
    "phone_type", "phone_code", "phone_country_code", "user_agent", "useragent", "user_type", "user_role", "user_count",
    "user_language", "user_timezone", "email_type", "email_count", "email_client", "account_type", "account_status",
    "order_by", "orderby", "order_direction", "sort_order", "order_type", "invoice_type", "invoice_count", "address_type",
  ]);

  // Same idea for compounds that are assembled from a prefix and a word. The
  // test is anchored at the end, so "product_name" is safe while "name" is not.
  const SAFE_SUFFIX = [
    /^(?:product|service|app|event|param|field|column|table|metric|tag|file|host|domain|method|class|function|brand|model)_name$/,
    /^(?:zip|postal|country|area|dial|currency|language|status|error|reason|response|http|exit|source|promo|coupon|discount|voucher|naics|sic|mcc|iso|geo|timezone)_code$/,
    /^(?:sort|cache|primary|foreign|partition|row|map|order|group|join|shard|dedupe|idempotency|routing|lookup)_key$/,
  ];

  const safeName = (info) => {
    if (SAFE_EXACT.has(info.flat) || SAFE_EXACT.has(info.joined)) { return true; }
    if (SAFE_SUFFIX.some((re) => re.test(info.flat))) { return true; }
    // A bare "utm" is a namespace, not a parameter. "utm_" is handled by the
    // tracking pack.
    return false;
  };

  // Values that announce themselves as examples. They still get a row, because
  // a template that was never filled in is worth knowing about, but the row
  // says so and the severity drops. A placeholder is not a capability.
  const PLACEHOLDER = new Set([
    "", "0", "1", "-1", "true", "false", "yes", "no", "on", "off", "null", "nil", "none", "undefined",
    "test", "testing", "demo", "example", "sample", "dummy", "fake", "changeme", "change_me", "change-me",
    "xxx", "xxxx", "xxxxx", "todo", "tbd", "n/a", "na", "-", "--", "...", "redacted", "removed", "hidden",
  ]);

  const looksPlaceholder = (value) => {
    const v = EvilShared.lower(EvilShared.trim(value));
    if (PLACEHOLDER.has(v)) { return true; }
    if (/^[<{[(](?:token|key|secret|value|email|id)[>}\])]$/i.test(v)) { return true; }
    if (/^(?:your|my|the)[-_](?:token|key|secret|password|email|id)(?:[-_]here)?$/i.test(v)) { return true; }
    if (/^[*x•]+$/i.test(v)) { return true; }
    return false;
  };

  // Token-like is a shape claim, not a guess about the server. It is used to
  // decide whether an unsubscribe/confirm parameter carries a capability or
  // just a preference flag.
  const looksTokenLike = (value) => {
    const v = String(value === null || value === undefined ? "" : value).trim();
    if (v.length < 10 || looksPlaceholder(v)) { return false; }
    if (EvilShared.jwtParts(v)) { return true; }
    if (EvilShared.opaqueShape(v)) { return true; }
    if (/^[0-9a-f-]{16,}$/i.test(v) && EvilShared.entropy(v) >= 3.0) { return true; }
    if (/^[A-Za-z0-9._~+/=-]{16,}$/.test(v) && EvilShared.entropy(v) >= 3.2) { return true; }
    return false;
  };

  // The auth-ish set decides whether an opaque value in an odd parameter is a
  // credential-grade identifier (high) or just a database key (medium).
  const AUTHISH = new Set([
    "token", "auth", "authorization", "key", "apikey", "secret", "session", "sess", "sid", "jwt", "otp", "sig",
    "signature", "credential", "credentials", "password", "passwd", "pwd", "bearer", "ticket", "code", "saml",
    "oauth", "oidc", "login", "magic", "nonce", "state", "assertion", "relaystate", "access", "refresh",
  ]);

  const authishName = (info) => info.segs.some((s) => AUTHISH.has(s)) || AUTHISH.has(info.flat) || AUTHISH.has(info.joined);

  const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const UUID_ANY = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const HEX_ONLY = /^[0-9a-f]+$/i;

  // ---------------------------------------------------------------- catalogue
  // One frozen table, so the UI and the notes can say exactly which rule spoke
  // without reading the code. Matchers read names from here; wording lives
  // here too, which keeps the same finding phrased the same way everywhere.
  const freeze = (x) => Object.freeze(x);
  // Rules are exported. Freezing only the rule object leaves its word arrays
  // editable by anyone holding RULES, so every array in a rule is frozen too.
  const rule = (id, category, severity, spec) => {
    const out = { id, category, severity };
    for (const [k, v] of Object.entries(spec || {})) {
      out[k] = Array.isArray(v) ? Object.freeze(v.slice()) : v;
    }
    return freeze(out);
  };

  const RULES = freeze({
    "param.auth.token": rule("param.auth.token", "auth.token", "critical", {
      label: "Login token",
      names: ["token", "code", "ticket", "assertion", "samlresponse", "jwt", "otp", "magic", "login", "auth", "key",
        "secret", "password", "pwd", "sig", "signature", "hmac", "bearer", "credential", "sessionid", "session", "sid"],
      exact: ["access_token", "id_token", "refresh_token", "samlresponse", "relaystate", "apikey", "api_key", "accesskey",
        "secretkey", "secret_key", "privatekey", "private_key", "clientsecret", "client_secret", "authtoken", "auth_token",
        "bearertoken", "bearer_token", "sessionid", "session_id", "jsessionid", "phpsessid", "csrf", "csrftoken", "xsrf"],
      title: "Login token in the query string",
      detail: "A value the server is meant to treat as proof of identity. Anyone who has the archive can try it before it expires; a token that is still live is a login without the password.",
      capability: capList(CAP.login, CAP.act),
    }),
    "param.auth.state": rule("param.auth.state", "auth.state", "high", {
      label: "OAuth state",
      names: ["state", "relaystate", "nonce", "code_challenge", "code_verifier"],
      exact: ["relaystate", "code_challenge", "code_verifier", "code_challenge_method"],
      title: "OAuth state or PKCE value",
      detail: "State ties a callback to the browser that started the flow, and a PKCE verifier ties an authorization code to its client. Leaked together with the code, both let a stranger finish the exchange.",
      capability: capList(CAP.login, CAP.replay),
    }),
    "param.email.action": rule("param.email.action", "email.action", "medium", {
      label: "Mail action",
      names: ["unsubscribe", "unsub", "optout", "preferences", "confirm", "verify", "activate", "reset", "invite", "accept", "join"],
      exact: ["opt_out", "optout", "oneclick", "one_click", "email_preferences", "notification_preferences", "manage_preferences"],
      title: "Mail action parameter",
      detail: "Names an action on a mailing list or an account. When the value is a token, the link performs the action without a password; when it is a flag, it only selects a page.",
      capability: capList(CAP.mail, CAP.unsubscribe),
    }),
    "param.cloud.signed": rule("param.cloud.signed", "cloud.signed", "high", {
      label: "Pre-signed cloud link",
      names: ["signature", "sig", "expires", "policy", "sv", "se", "sp", "sr", "st", "rlkey", "usp", "e", "download", "authuser"],
      exact: ["x-amz-signature", "x-amz-credential", "x-amz-expires", "x-amz-date", "x-amz-signedheaders", "x-amz-algorithm",
        "x-amz-security-token", "x-goog-signature", "x-goog-credential", "x-goog-date", "x-goog-expires", "x-goog-signedheaders",
        "x-goog-algorithm", "key-pair-id", "googleaccessid", "awsaccesskeyid", "rlkey", "usp", "authuser", "download"],
      prefixes: ["x-amz-", "x-goog-"],
      title: "Pre-signed cloud link",
      detail: "A link that carries its own authorization. Whoever holds the URL can use the cloud service as the signer until the signature expires or is revoked; no password is involved.",
      capability: capList(CAP.download, CAP.write, CAP.identify),
    }),
    "param.redirect": rule("param.redirect", "redirect", "high", {
      label: "Redirect parameter",
      names: ["url", "redirect", "next", "return", "continue", "target", "dest", "callback", "wreply"],
      exact: ["post_logout_redirect_uri", "redirect_uri", "redirect_url", "return_url", "return_to", "continue_url",
        "next_url", "target_url", "dest_url", "destination_url", "callback_url", "wreply", "redirect_to", "redirect"],
      title: "Redirect parameter",
      detail: "The server may send the browser to this value after an action. An attacker who can choose it can aim the user at a lookalike page; the nested URL itself is read by the URL scanner.",
      capability: capList(CAP.redirect),
    }),
    "param.pii": rule("param.pii", "pii", "medium", {
      label: "Personal data parameter",
      names: ["email", "mail", "user", "username", "phone", "msisdn", "address", "name", "firstname", "lastname", "dob",
        "ssn", "account", "customer", "order", "invoice"],
      exact: ["first_name", "last_name", "full_name", "display_name", "phone_number", "mobile_number", "email_address"],
      title: "Personal data in the query string",
      detail: "The parameter is named for a person, an account or an order. The value may be a direct identifier; when it is an address or a number, the value rule below is the stronger evidence.",
      capability: capList(CAP.identify),
    }),
    "param.tracking": rule("param.tracking", "tracking", "info", {
      label: "Tracking parameter",
      names: ["gclid", "dclid", "fbclid", "msclkid", "mc_cid", "mc_eid", "mkt_tok", "vero_id", "oly_anon_id", "oly_enc_id",
        "igshid", "twclid", "li_fat_id", "epik", "s_kwcid", "wickedid", "irclickid", "ttclid", "yclid", "_ga", "_gl"],
      exact: ["_hsenc", "_hsmi", "mkt_tok", "vero_id", "oly_anon_id", "oly_enc_id", "igshid", "li_fat_id", "s_kwcid", "wickedid", "irclickid", "_ga", "_gl"],
      prefixes: ["utm_"],
      title: "Tracking parameter",
      detail: "Identifies a campaign, a click or a recipient. It is not a credential, but it does link this message to a profile, and that link is often the point of the message.",
      capability: capList(CAP.track, CAP.identify),
    }),
    "param.id.opaque": rule("param.id.opaque", "id.opaque", "medium", {
      label: "Opaque identifier",
      names: [],
      title: "Opaque identifier",
      detail: "A long, high-entropy value that is not a known secret shape. It may be a session reference, a database key or a signed handle; the name and the context decide how much it can do.",
      capability: capList(CAP.correlate, CAP.identify),
    }),
    "param.duplicate": rule("param.duplicate", "param.anomaly", "info", {
      label: "Repeated parameter",
      names: [],
      title: "The same parameter appears more than once",
      detail: "Different servers pick the first, the last or all values. When the values disagree, a report can show one token while the server acts on another.",
      capability: capList(CAP.correlate),
    }),

    "value.secret.aws": rule("value.secret.aws", "secret.literal", "critical", {
      label: "AWS access key",
      title: "AWS access key in a value",
      detail: "Starts with AKIA or a sibling prefix, the shape of a long-lived AWS access key. The paired secret is not in this string, but a leaked key is half of a credential and is worth rotating.",
      capability: capList(CAP.spend, CAP.identify),
    }),
    "value.secret.google": rule("value.secret.google", "secret.literal", "critical", {
      label: "Google API key",
      title: "Google API key in a value",
      detail: "Matches Google's AIza key shape. Depending on the key's restrictions it can bill API calls or read data the project exposes; a browser key is often unrestricted.",
      capability: capList(CAP.spend, CAP.identify),
    }),
    "value.secret.github": rule("value.secret.github", "secret.literal", "critical", {
      label: "GitHub token",
      title: "GitHub token in a value",
      detail: "Matches a GitHub personal, OAuth or app token. The token can read and often write repositories, gists or packages as the account that created it.",
      capability: capList(CAP.write, CAP.identify),
    }),
    "value.secret.slack": rule("value.secret.slack", "secret.literal", "critical", {
      label: "Slack token",
      title: "Slack token in a value",
      detail: "Matches a Slack bot, user or app token. It can read channels the app is in, and sometimes post as the app.",
      capability: capList(CAP.write, CAP.identify),
    }),
    "value.secret.stripe": rule("value.secret.stripe", "secret.literal", "critical", {
      label: "Stripe live key",
      title: "Stripe live key in a value",
      detail: "A live-mode Stripe secret key can create charges, read customers and issue refunds. A test key is not a capability; this rule only matches sk_live_ and rk_live_.",
      capability: capList(CAP.spend, CAP.identify),
    }),
    "value.secret.pem": rule("value.secret.pem", "secret.literal", "critical", {
      label: "Private key",
      title: "Private key in a value",
      detail: "A PEM private-key header. The key body is not shown here, but anyone who has the archive has the whole block if it was pasted as one value.",
      capability: capList(CAP.act, CAP.identify),
    }),
    "value.secret.bearer": rule("value.secret.bearer", "secret.literal", "critical", {
      label: "Bearer credential",
      title: "Bearer credential in a value",
      detail: "An Authorization-style Bearer value. Whoever holds it can present it to the service until it expires; it is a password that happens to be long.",
      capability: capList(CAP.login, CAP.act),
    }),
    "value.secret.basic": rule("value.secret.basic", "secret.literal", "critical", {
      label: "Basic credentials",
      title: "Basic credentials in a value",
      detail: "Base64 is an encoding, not encryption. A Basic value decodes to a username and a password, and both are in the archive.",
      capability: capList(CAP.login, CAP.act),
    }),
    "value.secret.url-userinfo": rule("value.secret.url-userinfo", "secret.literal", "critical", {
      label: "Credentials in a URL",
      title: "Username and password in a URL",
      detail: "The URL carries userinfo before the host. Browsers and logs often keep it, and anyone who has the link can read the password without decoding anything.",
      capability: capList(CAP.login, CAP.act),
    }),
    "value.secret.jwt": rule("value.secret.jwt", "secret.literal", "critical", {
      label: "JWT",
      title: "JSON Web Token in a value",
      detail: "Three base64url parts with a JSON header and payload. The payload is readable without the key; the signature only stops someone changing it, not someone replaying it.",
      capability: capList(CAP.login, CAP.act),
    }),
    "value.jwt.claim.email": rule("value.jwt.claim.email", "pii", "medium", {
      label: "Email in a JWT",
      title: "Email address inside a JWT",
      detail: "The payload names a person. The token may be expired, but the address is still readable and still identifies them.",
      capability: capList(CAP.identify),
    }),
    "value.jwt.claim.redirect": rule("value.jwt.claim.redirect", "redirect", "high", {
      label: "Redirect in a JWT",
      title: "Redirect target inside a JWT",
      detail: "The payload tells the relying party where to send the browser. A leaked token that still works can be used to aim a victim at a lookalike.",
      capability: capList(CAP.redirect),
    }),
    "value.jwt.claim.url": rule("value.jwt.claim.url", "redirect", "high", {
      label: "URL in a JWT",
      title: "URL inside a JWT",
      detail: "A claim that is a URL. The token is not fetched; the address is listed so it can be judged, and the URL scanner will read it separately.",
      capability: capList(CAP.redirect),
    }),
    "value.jwt.claim.scope": rule("value.jwt.claim.scope", "id.opaque", "info", {
      label: "Scopes in a JWT",
      title: "Scopes inside a JWT",
      detail: "The payload lists what the token is allowed to do. It does not make the token usable, but it says how much the leak is worth.",
      capability: capList(CAP.correlate),
    }),
    "value.jwt.claim.subject": rule("value.jwt.claim.subject", "id.opaque", "low", {
      label: "Subject in a JWT",
      title: "Subject identifier inside a JWT",
      detail: "The payload names the subject the token was issued for. It is an identifier, not a secret, but it links the token to an account.",
      capability: capList(CAP.correlate, CAP.identify),
    }),
    "value.jwt.claim.audience": rule("value.jwt.claim.audience", "id.opaque", "info", {
      label: "Audience in a JWT",
      title: "Audience or issuer inside a JWT",
      detail: "The payload names the service the token was made for. It narrows where the token can be used.",
      capability: capList(CAP.correlate),
    }),
    "value.pii.email": rule("value.pii.email", "pii", "medium", {
      label: "Email address",
      title: "Email address in a value",
      detail: "A syntactically valid address. It identifies a person or a role and is enough to target mail, guess accounts or cross-reference another archive.",
      capability: capList(CAP.identify),
    }),
    "value.pii.phone": rule("value.pii.phone", "pii", "medium", {
      label: "Phone number",
      title: "Phone number in a value",
      detail: "An E.164 number. It identifies a subscriber and is usable for calls, messages and SIM-swap attempts.",
      capability: capList(CAP.identify),
    }),
    "value.pii.ip": rule("value.pii.ip", "pii", "low", {
      label: "IP address",
      title: "IP address in a value",
      detail: "A network address. On its own it locates a connection, not a person, but combined with a timestamp or a mail header it narrows both.",
      capability: capList(CAP.identify, CAP.correlate),
    }),
    "value.pii.coords": rule("value.pii.coords", "pii", "high", {
      label: "Coordinates",
      title: "Coordinates in a value",
      detail: "A latitude and longitude pair inside valid ranges. It points at a place on the ground, often a home or a workplace.",
      capability: capList(CAP.locate, CAP.identify),
    }),
    "value.pii.iban": rule("value.pii.iban", "pii", "high", {
      label: "IBAN",
      title: "Bank account number in a value",
      detail: "Passes the IBAN mod-97 check. It identifies a bank account; with a name and a mandate it is enough to arrange a transfer or a direct debit.",
      capability: capList(CAP.identify, CAP.spend),
    }),
    "value.pii.ssn": rule("value.pii.ssn", "pii", "high", {
      label: "US Social Security number",
      title: "Social Security number in a value",
      detail: "Matches the 3-2-4 shape and avoids the ranges the SSA never issues. It is a strong identifier in the United States and is difficult to change.",
      capability: capList(CAP.identify),
    }),
    "value.pii.card": rule("value.pii.card", "pii", "high", {
      label: "Card number",
      title: "Payment card number in a value",
      detail: "Passes the Luhn check at a card-like length. If the account is live, the number can be used for card-not-present payments; the check does not prove the card exists.",
      capability: capList(CAP.spend, CAP.identify),
    }),
    "value.opaque": rule("value.opaque", "id.opaque", "medium", {
      label: "Opaque value",
      title: "Opaque identifier in a value",
      detail: "A long, high-entropy string with a base64, base64url or hex shape. It is not a known secret pattern, but it is specific enough to be a handle, a session reference or a key.",
      capability: capList(CAP.correlate),
    }),

    "header.unsubscribe": rule("header.unsubscribe", "header.leak", "high", {
      label: "Unsubscribe token",
      names: ["list-unsubscribe", "list-unsubscribe-post"],
      title: "One-click unsubscribe link",
      detail: "The header carries a URL that performs an action on the subscription. A token in it is a capability: anyone who has the message can unsubscribe the recipient, and sometimes read or change preferences.",
      capability: capList(CAP.mail, CAP.unsubscribe),
    }),
    "header.esp": rule("header.esp", "header.leak", "medium", {
      label: "ESP identifier",
      names: [],
      title: "Mail provider identifier",
      detail: "An X- header from a mailing provider names a recipient, a campaign or a send job. It ties the archive to a mailing list and often to a person.",
      capability: capList(CAP.identify, CAP.track),
    }),
    "header.feedback": rule("header.feedback", "header.leak", "medium", {
      label: "Feedback-ID",
      names: ["feedback-id"],
      title: "Feedback-ID",
      detail: "The campaign:customer:mailing:ESP tuple. It identifies the sender's campaign and customer, and sometimes the recipient's list membership.",
      capability: capList(CAP.identify, CAP.track),
    }),
    "header.dkim": rule("header.dkim", "header.leak", "medium", {
      label: "DKIM identity",
      names: ["dkim-signature"],
      title: "DKIM signing identity",
      detail: "Names the signing domain, selector and identity. It is not a reusable credential, but it ties the message to a sending domain and a key that can be looked up.",
      capability: capList(CAP.identify, CAP.correlate),
    }),
    "header.arc": rule("header.arc", "header.leak", "medium", {
      label: "ARC identity",
      names: ["arc-seal", "arc-message-signature", "arc-authentication-results"],
      title: "ARC chain identity",
      detail: "The ARC set records each forwarder's domain and selector. It maps the path a message took through mailing infrastructure.",
      capability: capList(CAP.identify, CAP.correlate),
    }),
    "header.address": rule("header.address", "header.leak", "medium", {
      label: "Delivery address",
      names: ["return-path", "delivered-to", "x-original-to", "envelope-to", "x-envelope-to", "original-recipient", "x-rcpt-to"],
      title: "Delivery address in a header",
      detail: "The envelope address is the mailbox the message was actually delivered to, which is often more specific than the To: line. It identifies the recipient and their provider.",
      capability: capList(CAP.identify),
    }),
    "header.ip": rule("header.ip", "header.leak", "medium", {
      label: "Client IP",
      names: ["x-originating-ip", "x-forwarded-for", "x-real-ip", "x-client-ip", "forwarded", "true-client-ip", "cf-connecting-ip"],
      title: "Client address in a header",
      detail: "The header records a client or forwarding address. It locates the connection, and next to a timestamp it narrows who sent the message.",
      capability: capList(CAP.identify, CAP.correlate),
    }),
    "header.auth-key": rule("header.auth-key", "header.leak", "critical", {
      label: "Credential header",
      names: ["x-api-key", "api-key", "x-auth-token", "x-access-token", "x-csrf-token", "x-session-id", "x-session-token"],
      title: "Credential header",
      detail: "The header name says it carries an API key or a session token. Even a short value here is a credential, not a preference.",
      capability: capList(CAP.login, CAP.act),
    }),
    "header.cookie": rule("header.cookie", "header.leak", "critical", {
      label: "Session cookie",
      names: ["cookie", "set-cookie"],
      title: "Session cookie in a header",
      detail: "A cookie whose name is used for sessions. If the value is still live, the cookie is a login; archives of requests often contain exactly that.",
      capability: capList(CAP.login, CAP.act),
    }),
    "header.authorization": rule("header.authorization", "header.leak", "critical", {
      label: "Authorization header",
      names: ["authorization", "proxy-authorization"],
      title: "Authorization header",
      detail: "The header that carries credentials to the server. Even when the scheme is unfamiliar, the value is meant to authenticate and should not be in an archive.",
      capability: capList(CAP.login, CAP.act),
    }),

    "attachment.pdf.uri": rule("attachment.pdf.uri", "attachment.risk", "medium", {
      label: "PDF link",
      title: "Link inside a PDF",
      detail: "A /URI action makes part of the page clickable. The target is not fetched here; it is listed so the link can be judged before the PDF is opened.",
      capability: capList(CAP.callout, CAP.redirect),
    }),
    "attachment.pdf.action": rule("attachment.pdf.action", "attachment.risk", "high", {
      label: "PDF automatic action",
      title: "PDF action that runs on open",
      detail: "An OpenAction, additional action, JavaScript, Launch or SubmitForm entry. Opening the PDF can run code, open a file or send data without a click.",
      capability: capList(CAP.execute, CAP.callout),
    }),
    "attachment.office.external": rule("attachment.office.external", "attachment.risk", "high", {
      label: "Office external relationship",
      title: "Office file points outside the document",
      detail: "An external relationship or template target. When the document opens, Office may fetch the target, which tells the host that the file was opened and can deliver a remote payload.",
      capability: capList(CAP.callout, CAP.execute),
    }),
    "attachment.office.macro": rule("attachment.office.macro", "attachment.risk", "high", {
      label: "Office macro",
      title: "Office file mentions a macro project",
      detail: "The strings mention a VBA project. Macros are code, and a document that carries one can run when the user enables content.",
      capability: capList(CAP.execute),
    }),
    "attachment.vcard": rule("attachment.vcard", "attachment.risk", "medium", {
      label: "vCard field",
      title: "Contact details in a vCard",
      detail: "The attachment is a contact card. Email, phone, URL and photo fields identify a person and are easy to import into another address book.",
      capability: capList(CAP.identify, CAP.callout),
    }),
    "attachment.ics": rule("attachment.ics", "attachment.risk", "medium", {
      label: "Calendar field",
      title: "Calendar invite with an external reference",
      detail: "The invite carries a URL, an attendee address, an attachment or coordinates. Opening it can call out to a server, and the fields identify the people involved.",
      capability: capList(CAP.identify, CAP.callout),
    }),
    "attachment.archive.shortcut": rule("attachment.archive.shortcut", "attachment.risk", "high", {
      label: "Shortcut in an archive",
      title: "Archive contains an internet shortcut",
      detail: "A .url, .webloc or .lnk inside an archive opens a target when double-clicked. It is a common way to turn a harmless-looking download into a trip to a stranger's site; the archive is not unpacked here.",
      capability: capList(CAP.callout, CAP.execute),
    }),
    "attachment.shortcut": rule("attachment.shortcut", "attachment.risk", "high", {
      label: "Internet shortcut",
      title: "Internet shortcut file",
      detail: "The file is a shortcut, not a document. Opening it sends the browser or the shell to the URL it names.",
      capability: capList(CAP.callout),
    }),
  });

  // Rule ids grouped by category, used by the summary. Built once, frozen.
  const grouped = {};
  for (const [id, r] of Object.entries(RULES)) {
    (grouped[r.category] = grouped[r.category] || []).push(id);
  }
  const RULES_BY_CATEGORY = freeze(Object.fromEntries(Object.entries(grouped).map(([k, v]) => [k, freeze(v.sort())])));

  // ---------------------------------------------------------------- names
  // A compiled view of a pack: exact spellings, segment words, prefixes. It is
  // cheap to build and makes the hot path a few Set lookups instead of a
  // regex per parameter per message.
  const compile = (spec) => {
    const exact = new Set();
    for (const n of spec.exact || []) {
      const flat = EvilShared.lower(n).replace(/[^a-z0-9]+/g, "");
      exact.add(EvilShared.lower(n));
      exact.add(flat);
    }
    return {
      names: new Set((spec.names || []).map((n) => EvilShared.lower(n))),
      exact,
      prefixes: (spec.prefixes || []).map((p) => EvilShared.lower(p)),
    };
  };

  const MATCH = freeze(Object.fromEntries(Object.entries(RULES).map(([id, r]) => [id, compile(r)])));

  const packMatches = (id, info) => {
    const m = MATCH[id];
    if (!m) { return false; }
    if (m.exact.has(info.flat) || m.exact.has(info.joined)) { return true; }
    for (const p of m.prefixes) {
      if (info.flat.startsWith(p) || info.joined.startsWith(p.replace(/[^a-z0-9]+/g, ""))) { return true; }
    }
    for (const s of info.segs) { if (m.names.has(s)) { return true; } }
    return false;
  };

  // State names are checked before token names because the spec lists "nonce"
  // in both packs. A nonce is replay material, not a login; state wins and the
  // overlap is resolved once here instead of producing two rows for one value.
  const STATE_ONLY = new Set(["state", "relaystate", "nonce", "code_challenge", "code_verifier", "code_challenge_method"]);
  const isStateName = (info) => STATE_ONLY.has(info.flat) || STATE_ONLY.has(info.joined) || info.segs.some((s) => STATE_ONLY.has(s));

  // Cloud names that are too generic to trust alone. "sig" and "Expires" are
  // everywhere; they only become a cloud finding when a sibling parameter or
  // the host says which cloud it is.
  const CLOUD_WEAK = new Set(["signature", "sig", "expires", "policy", "sv", "se", "sp", "sr", "st", "e", "download", "authuser"]);
  const cloudStrongName = (info) => packMatches("param.cloud.signed", info) && !CLOUD_WEAK.has(info.flat) && !info.segs.every((s) => CLOUD_WEAK.has(s));

  const trackingName = (info) => packMatches("param.tracking", info) || info.flat.startsWith("utm_") || info.segs[0] === "utm";

  // The text a parameter name is allowed to contribute to a title. Control
  // characters and absurd lengths are the archive's problem, not the report's.
  const nameFor = (name) => EvilShared.visible(name, 80) || "(unnamed)";

  // ---------------------------------------------------------------- evidence
  // The raw value lives in a WeakMap, never on the finding. A finding can be
  // copied, JSON.stringify'd or pasted into a report without carrying the
  // secret along. reveal() is the only door back, and it asks for a confirm.
  const RAW = new WeakMap();
  const RAW_KEEP = 4096;

  const EMAIL_ONE = /^[^\s@<>()]+@[^\s@<>()]+\.[A-Za-z]{2,}$/;

  const maskValue = (value, category = "") => {
    const s = String(value === null || value === undefined ? "" : value);
    if (!s.length) { return ""; }
    if (EMAIL_ONE.test(s)) { return EvilShared.maskEmail(s); }
    if (category === "pii" && s.includes("@") && s.length < 320) {
      const m = /[^\s@<>()]+@[^\s@<>()]+\.[A-Za-z]{2,}/.exec(s);
      if (m && m[0].length > s.length * 0.6) { return EvilShared.maskEmail(m[0]); }
    }
    // Three characters at each end for long values, so a URL or a JWT still
    // shows its prefix and its tail without showing the middle.
    return EvilShared.mask(s, s.length > 40 ? 3 : 2);
  };

  const hashValue = (value) => EvilShared.hashAsync(String(value === null || value === undefined ? "" : value));
  const hashValueSync = (value) => EvilShared.hashSync(String(value === null || value === undefined ? "" : value));

  // Async upgrade for a list that was produced synchronously. The caller can
  // await this once at the end of a message and get SHA-256 everywhere; a
  // caller that cannot await keeps the fnv1a hash and a report that still
  // correlates equal values.
  const hashFindings = async (list) => {
    const out = Array.isArray(list) ? list : [];
    for (const f of out) {
      const raw = RAW.get(f);
      if (raw === undefined) { continue; }
      f.valueHash = await EvilShared.hashAsync(raw);
    }
    return out;
  };

  // Deliberately loud: the second argument has to say confirm: true. Without
  // it the function returns the masked value, which is what every export and
  // every report should use.
  const reveal = (finding, options) => {
    if (!finding || typeof finding !== "object") { return ""; }
    if (!options || typeof options !== "object") { options = {}; }
    const masked = String(finding.valueMasked || "");
    if (!options || options.confirm !== true) { return masked; }
    const raw = RAW.get(finding);
    return raw === undefined ? masked : raw;
  };

  const clean = (s, max = 400) => EvilShared.visible(s, max);

  const cleanHost = (h) => EvilShared.lower(String(h || "")).replace(/^\.+|\.+$/g, "").slice(0, 255);

  // A caller may hand us a source record, an EvilMime part, a part id, or a
  // flat context with part/partId/header/offset at the top. They all mean the
  // same five evidence fields, so resolve them once here instead of letting
  // "[object Object]" become a part id in the report.
  const partIdOf = (part) => {
    if (part === null || part === undefined || part === "") { return null; }
    if (typeof part === "object") {
      for (const key of ["part", "id", "partId"]) {
        const v = part[key];
        if (v !== null && v !== undefined && v !== "" && typeof v !== "object") { return clean(v, 120) || null; }
      }
      return null;
    }
    return clean(part, 120) || null;
  };

  const numberOrNull = (v) => {
    if (Number.isFinite(v)) { return v; }
    if (typeof v === "string" && v.trim() && Number.isFinite(Number(v))) { return Number(v); }
    return null;
  };

  const normalizeSource = (source, fallback = null) => {
    const s = source && typeof source === "object" ? source : {};
    const fb = fallback && typeof fallback === "object" ? fallback : {};
    const partSource = fb.part && typeof fb.part === "object" ? fb.part : null;
    const headerRaw = s.header !== undefined ? s.header : (fb.header !== undefined ? fb.header : null);
    const header = headerRaw && typeof headerRaw === "object" ? (headerRaw.name || headerRaw.header || null) : headerRaw;
    const partRaw = s.part !== undefined ? s.part
      : s.id !== undefined ? s.id
        : fb.partId !== undefined && fb.partId !== null ? fb.partId : fb.part;
    const offsetRaw = s.offset !== undefined ? s.offset : fb.offset;
    const depthRaw = s.mimeDepth !== undefined ? s.mimeDepth
      : fb.mimeDepth !== undefined ? fb.mimeDepth : (partSource && partSource.depth);
    const encodingRaw = s.encoding !== undefined ? s.encoding
      : fb.encoding !== undefined && fb.encoding !== null ? fb.encoding
        : (partSource && partSource.transferEncoding);
    return {
      part: partRaw === null || partRaw === undefined ? null : partIdOf(partRaw),
      header: header === null || header === undefined ? null : (clean(header, 120) || null),
      offset: numberOrNull(offsetRaw),
      mimeDepth: Number.isFinite(depthRaw) ? depthRaw : (Number.isFinite(Number(depthRaw)) && depthRaw !== null ? Number(depthRaw) : 0),
      encoding: encodingRaw === null || encodingRaw === undefined ? null : (clean(encodingRaw, 60) || null),
    };
  };

  // The caller may hand us a parsed URL, a source object, or both. This is the
  // one place that decides what scheme/host/path a finding inherits.
  const baseContext = (ctx = {}) => {
    const c = ctx && typeof ctx === "object" ? ctx : {};
    const parsed = c.parsed && typeof c.parsed === "object" ? c.parsed : null;
    let scheme = c.scheme || (parsed && parsed.scheme) || "";
    let host = c.host || (parsed && parsed.host) || "";
    let path = c.path || (parsed && parsed.path) || "";
    if ((!host || !scheme) && c.href) {
      const u = EvilShared.urlOf(c.href);
      if (u) { scheme = scheme || u.protocol.replace(/:$/, ""); host = host || u.hostname; path = path || u.pathname; }
    }
    return {
      source: normalizeSource(c.source || c, c),
      decodedFrom: Array.isArray(c.decodedFrom) ? c.decodedFrom.slice(0, 8).map((x) => clean(x, 80)) : [],
      scheme: clean(EvilShared.lower(scheme), 20),
      host: cleanHost(host),
      path: clean(path, 2048),
      param: c.param ? clean(c.param, 120) : "",
      signed: c.signed && typeof c.signed === "object" ? c.signed : null,
      now: Number.isFinite(c.now) ? c.now : Date.now(),
      claim: c.claim ? clean(c.claim, 60) : "",
    };
  };

  const findingFrom = (fields, ctx) => {
    const base = baseContext(ctx || fields.ctx || {});
    const raw = fields.value === null || fields.value === undefined ? "" : String(fields.value);
    const hasValue = raw.length > 0;
    const masked = fields.valueMasked !== undefined ? fields.valueMasked : maskValue(raw, fields.category);
    const source = fields.source !== undefined
      ? normalizeSource(fields.source, {
        ...(ctx && typeof ctx === "object" ? ctx : {}), ...base,
        partId: base.source.part, part: base.source.part, header: base.source.header,
        offset: base.source.offset, mimeDepth: base.source.mimeDepth, encoding: base.source.encoding,
      })
      : base.source;
    const decoded = Array.isArray(fields.decodedFrom) ? fields.decodedFrom : base.decodedFrom;
    const f = {
      category: clean(fields.category || "unknown", 40),
      severity: rank(fields.severity) < 9 ? fields.severity : "info",
      rule: clean(fields.rule || `param.${fields.category || "unknown"}`, 80),
      param: clean(fields.param !== undefined ? fields.param : base.param, 120) || "(value)",
      valueMasked: clean(masked, 220),
      valueHash: fields.valueHash || (hasValue ? EvilShared.hashSync(raw) : ""),
      valueLen: Number.isFinite(fields.valueLen) ? fields.valueLen : raw.length,
      scheme: fields.scheme !== undefined ? clean(EvilShared.lower(fields.scheme), 20) : base.scheme,
      host: fields.host !== undefined ? cleanHost(fields.host) : base.host,
      path: fields.path !== undefined ? clean(fields.path, 2048) : base.path,
      source,
      decodedFrom: decoded.slice(0, 8).map((x) => clean(x, 80)),
      confidence: EvilShared.clamp(Number.isFinite(fields.confidence) ? fields.confidence : 0.5, 0, 1),
      title: clean(fields.title || "Finding", 220),
      detail: clean(fields.detail || "", 800),
      capability: Array.isArray(fields.capability) ? fields.capability.slice(0, 6).map((x) => clean(x, 80)) : [],
    };
    if (fields.expires) { f.expires = clean(fields.expires, 40); }
    if (fields.claim) { f.claim = clean(fields.claim, 60); }
    if (hasValue && raw.length <= RAW_KEEP) { RAW.set(f, raw); }
    return f;
  };

  // The required public name. It accepts the finding fields directly; a
  // caller that already has a value can pass it as `value` and never see it
  // again.
  const makeFinding = (fields) => {
    const f = fields && typeof fields === "object" ? fields : {};
    return findingFrom(f, f.ctx);
  };

  // ---------------------------------------------------------------- literals
  // A short table of shapes that are secrets on their own. Each pattern is
  // matched against the whole value and against substrings, because a token
  // pasted into a redirect parameter is still a token.
  const SECRET_PATTERNS = freeze([
    { rule: "value.secret.aws", re: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b/g },
    { rule: "value.secret.google", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
    { rule: "value.secret.github", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/g },
    { rule: "value.secret.slack", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
    { rule: "value.secret.stripe", re: /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/g },
    { rule: "value.secret.pem", re: /-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----/g },
    { rule: "value.secret.url-userinfo", re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s\/:@]+:[^\s\/@]{3,}@/gi },
  ]);

  const eachMatch = (re, text, cap, fn) => {
    re.lastIndex = 0;
    let m, n = 0;
    while ((m = re.exec(text)) && n < cap) {
      if (!m[0]) { re.lastIndex++; continue; }
      n++;
      fn(m[0], m);
      if (re.lastIndex <= m.index) { re.lastIndex = m.index + 1; }
    }
  };

  const severityOf = (ruleId, fallback = "high") => {
    const r = RULES[ruleId];
    return r ? r.severity : fallback;
  };

  const scanSecrets = (text, ctx, out) => {
    for (const p of SECRET_PATTERNS) {
      const r = RULES[p.rule];
      if (!r) { continue; }
      eachMatch(p.re, text, 4, (match) => {
        // The URL-userinfo rule matches the whole URL fragment. Its mask still
        // hides the password, and the title says where it was.
        out.push(findingFrom({
          category: r.category,
          severity: r.severity,
          rule: p.rule,
          value: match,
          title: r.title,
          detail: r.detail,
          confidence: 0.97,
          capability: r.capability,
        }, ctx));
      });
    }

    // Bearer and Basic are handled separately because the interesting part is
    // the token after the scheme, not the word "Bearer".
    eachMatch(/\bBearer\s+([A-Za-z0-9._~+/=-]{12,})/gi, text, 4, (match, m) => {
      const token = m[1] || "";
      if (EvilShared.jwtParts(token)) { return; } // the JWT rule is the better row
      const r = RULES["value.secret.bearer"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: token,
        title: r.title, detail: r.detail, confidence: 0.95, capability: r.capability,
      }, ctx));
    });

    eachMatch(/\bBasic\s+([A-Za-z0-9+/=]{8,})/gi, text, 4, (match, m) => {
      const b64 = m[1] || "";
      const decoded = EvilShared.b64ToText(b64);
      const sep = decoded.indexOf(":");
      if (sep < 1 || !decoded.slice(0, sep).trim()) { return; }
      const r = RULES["value.secret.basic"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: b64,
        title: r.title,
        detail: "Decodes to a username and a password. Base64 is not encryption; the pair is in the archive.",
        confidence: 0.98,
        capability: r.capability,
      }, ctx));
    });
  };

  // ---------------------------------------------------------------- jwt
  // A JWT is read, never verified. The payload is what leaked; the signature
  // only says whether the sender could have signed it.
  const JWT_CANDIDATE = /[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}/g;

  const jwtClaimText = (v) => {
    if (typeof v === "string") { return v; }
    if (typeof v === "number" || typeof v === "boolean") { return String(v); }
    if (Array.isArray(v)) { return v.filter((x) => typeof x === "string" || typeof x === "number").join(" "); }
    return "";
  };

  const jwtExpiry = (payload, now) => {
    const exp = Number(payload && payload.exp);
    if (!Number.isFinite(exp) || exp <= 0 || exp > 4102444800) { return ""; }
    const when = new Date(exp * 1000);
    if (Number.isNaN(when.getTime())) { return ""; }
    return when.toISOString().slice(0, 19).replace("T", " ") + " UTC";
  };

  const scanJwt = (text, ctx, out) => {
    const seen = new Set();
    eachMatch(JWT_CANDIDATE, text, 3, (match) => {
      if (seen.has(match)) { return; }
      const parts = EvilShared.jwtParts(match);
      if (!parts) { return; }
      const header = parts.header || {};
      const payload = parts.payload || {};
      const standard = header.alg || payload.iss || payload.sub || payload.aud || payload.exp || payload.iat || payload.email || payload.scope || payload.client_id;
      if (!standard) { return; }
      seen.add(match);
      const r = RULES["value.secret.jwt"];
      const expires = jwtExpiry(payload, ctx.now);
      const unsigned = EvilShared.lower(header.alg) === "none";
      out.push(findingFrom({
        category: r.category,
        severity: unsigned ? "critical" : r.severity,
        rule: r.id,
        value: match,
        title: r.title,
        detail: `${r.detail}${unsigned ? " The header says alg=none, so the token is unsigned." : ""}${expires ? ` The payload expires ${expires}.` : ""}`,
        confidence: 0.99,
        capability: r.capability,
        ...(expires ? { expires } : {}),
      }, ctx));

      const claim = (key, value, ruleId, category, severity, title, detail, capability, confidence = 0.8) => {
        const raw = jwtClaimText(value);
        if (!raw || raw.length > 2048) { return; }
        out.push(findingFrom({
          category, severity, rule: ruleId, value: raw,
          title, detail, confidence, capability,
          claim: key,
        }, { ...ctx, claim: key }));
      };

      // The claims the spec asks for, plus the ones that routinely carry a
      // person or a destination. A URL is flagged even when its key is not
      // redirect_uri; the URL scanner does the extraction later.
      for (const key of ["email", "preferred_username", "upn", "unique_name"]) {
        if (typeof payload[key] === "string" && payload[key].includes("@")) {
          claim(key, payload[key], "value.jwt.claim.email", "pii", "medium",
            "Email address inside a JWT", "The payload names a person. The token may be expired, but the address is still readable and still identifies them.",
            capList(CAP.identify));
        }
      }
      for (const key of ["redirect_uri", "redirect", "return_url", "return_to", "continue", "next"]) {
        if (typeof payload[key] === "string" && EvilShared.isHttp(payload[key])) {
          const u = EvilShared.urlOf(payload[key]);
          claim(key, payload[key], "value.jwt.claim.redirect", "redirect", "high",
            "Redirect target inside a JWT", "The payload tells the relying party where to send the browser. A leaked token that still works can be used to aim a victim at a lookalike.",
            capList(CAP.redirect), 0.9);
          if (u && out.length) {
            const last = out[out.length - 1];
            last.scheme = EvilShared.lower(u.protocol.replace(/:$/, ""));
            last.host = cleanHost(u.hostname);
            last.path = clean(u.pathname, 2048);
          }
        }
      }
      for (const key of ["scope", "scp", "permissions", "roles", "groups"]) {
        const v = payload[key];
        if (typeof v === "string" || Array.isArray(v)) {
          claim(key, v, "value.jwt.claim.scope", "id.opaque", "info",
            "Scopes inside a JWT", "The payload lists what the token is allowed to do. It does not make the token usable, but it says how much the leak is worth.",
            capList(CAP.correlate), 0.65);
        }
      }
      for (const key of ["sub", "uid", "user_id", "oid", "sid", "jti"]) {
        if (typeof payload[key] === "string" || typeof payload[key] === "number") {
          claim(key, payload[key], "value.jwt.claim.subject", "id.opaque", "low",
            "Subject identifier inside a JWT", "The payload names the subject the token was issued for. It is an identifier, not a secret, but it links the token to an account.",
            capList(CAP.correlate, CAP.identify), 0.6);
        }
      }
      for (const key of ["aud", "iss", "azp", "client_id"]) {
        if (typeof payload[key] === "string" || Array.isArray(payload[key])) {
          claim(key, payload[key], "value.jwt.claim.audience", "id.opaque", "info",
            "Audience or issuer inside a JWT", "The payload names the service the token was made for. It narrows where the token can be used.",
            capList(CAP.correlate), 0.55);
        }
      }
      for (const [key, value] of Object.entries(payload)) {
        if (!/^(?:redirect|return|continue|next|callback|url|uri|target|dest|link|href)$/i.test(key)) { continue; }
        if (typeof value !== "string" || !EvilShared.isHttp(value)) { continue; }
        if (["redirect_uri", "redirect", "return_url", "return_to", "continue", "next"].includes(key)) { continue; }
        const u = EvilShared.urlOf(value);
        claim(key, value, "value.jwt.claim.url", "redirect", "high",
          "URL inside a JWT", "A claim that is a URL. The token is not fetched; the address is listed so it can be judged, and the URL scanner will read it separately.",
          capList(CAP.redirect), 0.75);
        if (u && out.length) {
          const last = out[out.length - 1];
          last.scheme = EvilShared.lower(u.protocol.replace(/:$/, ""));
          last.host = cleanHost(u.hostname);
          last.path = clean(u.pathname, 2048);
        }
      }
    });
  };

  // ---------------------------------------------------------------- pii shapes
  // Each check is a shape check first and a plausibility check second. A
  // random number that happens to have four dots is not an IP address, and a
  // nine-digit order number is not a Social Security number.

  const EMAIL_RE = /[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+/g;
  const ROLE_LOCAL = /^(?:noreply|no-reply|donotreply|do-not-reply|postmaster|abuse|support|help|info|admin|administrator|sales|contact|hello|team|billing|privacy|security|dmca|webmaster|hostmaster|mailer-daemon|notifications?|news|newsletter|marketing|office|jobs|careers|press|media|legal)$/i;

  const emailOk = (s) => {
    if (!s || s.length > 254) { return false; }
    const at = s.lastIndexOf("@");
    if (at < 1 || at === s.length - 1) { return false; }
    const local = s.slice(0, at), domain = s.slice(at + 1);
    if (local.length > 64 || domain.length > 253) { return false; }
    if (local.startsWith(".") || local.endsWith(".") || local.includes("..")) { return false; }
    if (!domain.includes(".") || domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) { return false; }
    return domain.split(".").every((label) => label.length > 0 && label.length <= 63 && /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label));
  };

  const roleEmail = (s) => {
    const local = s.slice(0, Math.max(0, s.lastIndexOf("@")));
    return ROLE_LOCAL.test(local);
  };

  const phoneOk = (s) => {
    const d = s.replace(/[^\d]/g, "");
    if (d.length < 8 || d.length > 15) { return false; }
    if (/^(\d)\1+$/.test(d)) { return false; }
    // E.164 country codes never start with 0. A leading +1 is fine; a leading
    // +0 is a number that cannot be dialled.
    if (d[0] === "0") { return false; }
    return true;
  };

  const ipv4Ok = (s) => {
    const parts = s.split(".");
    if (parts.length !== 4) { return false; }
    return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 && (p === "0" || !p.startsWith("0")));
  };

  const ipv6Ok = (s) => {
    if (!s || !s.includes(":")) { return false; }
    if ((s.match(/::/g) || []).length > 1) { return false; }
    const halves = s.split("::");
    if (halves.length > 2) { return false; }
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
    const groups = left.concat(right);
    if (!groups.length) { return false; }
    if (!groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) { return false; }
    if (halves.length === 1 && groups.length !== 8) { return false; }
    if (halves.length === 2 && groups.length >= 8) { return false; }
    // "12:30:45" is a time, not an address. Require a letter, a compression,
    // or the full eight groups.
    if (!/[a-f]/i.test(s) && !s.includes("::") && groups.length !== 8) { return false; }
    return true;
  };

  const coordsOk = (lat, lon) => {
    const a = Number(lat), b = Number(lon);
    return Number.isFinite(a) && Number.isFinite(b) && Math.abs(a) <= 90 && Math.abs(b) <= 180 && !(a === 0 && b === 0);
  };

  const ibanOk = (s) => {
    const t = s.replace(/[\s-]/g, "").toUpperCase();
    if (t.length < 15 || t.length > 34 || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(t)) { return false; }
    const moved = t.slice(4) + t.slice(0, 4);
    let rem = 0;
    for (const ch of moved) {
      if (ch >= "0" && ch <= "9") { rem = (rem * 10 + (ch.charCodeAt(0) - 48)) % 97; }
      else if (ch >= "A" && ch <= "Z") { rem = (rem * 100 + (ch.charCodeAt(0) - 55)) % 97; }
      else { return false; }
    }
    return rem === 1;
  };

  const ssnOk = (s) => {
    const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(s);
    if (!m) { return false; }
    const area = m[1], group = m[2], serial = m[3];
    if (area === "000" || area === "666" || area[0] === "9") { return false; }
    if (group === "00" || serial === "0000") { return false; }
    return true;
  };

  const luhnOk = (digits) => {
    if (!/^\d{13,19}$/.test(digits)) { return false; }
    if (/^(\d)\1+$/.test(digits)) { return false; }
    let sum = 0, alt = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let n = digits.charCodeAt(i) - 48;
      if (alt) { n *= 2; if (n > 9) { n -= 9; } }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  };

  const cardCandidate = (s) => {
    const digits = s.replace(/[^\d]/g, "");
    if (digits.length < 13 || digits.length > 19) { return ""; }
    return luhnOk(digits) ? digits : "";
  };

  // ---------------------------------------------------------------- pii scan
  const scanPii = (text, ctx, out) => {
    const emails = [];
    eachMatch(EMAIL_RE, text, 5, (match) => {
      const s = match.replace(/[.,;:]+$/, "");
      if (!emailOk(s) || emails.includes(s)) { return; }
      emails.push(s);
      const r = RULES["value.pii.email"];
      const role = roleEmail(s);
      out.push(findingFrom({
        category: r.category,
        severity: role ? "low" : r.severity,
        rule: r.id,
        value: s,
        title: role ? "Role email address in a value" : r.title,
        detail: role
          ? "A syntactically valid address at a role mailbox. It identifies an organisation or a function, not a person, so it is a weaker identifier."
          : r.detail,
        confidence: role ? 0.75 : 0.9,
        capability: r.capability,
      }, ctx));
    });

    eachMatch(/(?<![\w.])\+[1-9](?:[ \t().-]*\d){7,14}(?![\w])/g, text, 3, (match) => {
      const compact = match.replace(/[\s().-]/g, "");
      if (!phoneOk(compact)) { return; }
      const r = RULES["value.pii.phone"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: match,
        title: r.title, detail: r.detail, confidence: 0.8, capability: r.capability,
      }, ctx));
    });

    eachMatch(/(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/g, text, 3, (match) => {
      if (!ipv4Ok(match)) { return; }
      if (match === "0.0.0.0" || match === "255.255.255.255") { return; }
      const r = RULES["value.pii.ip"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: match,
        title: r.title, detail: r.detail, confidence: 0.7, capability: r.capability,
      }, ctx));
    });

    eachMatch(/(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])/gi, text, 3, (match) => {
      if (!ipv6Ok(match) || match.length < 3) { return; }
      const r = RULES["value.pii.ip"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: match,
        title: "IPv6 address in a value", detail: r.detail, confidence: 0.65, capability: r.capability,
      }, ctx));
    });

    eachMatch(/(?<![\d.])(-?\d{1,2}\.\d{3,})\s*[,;]\s*(-?\d{1,3}\.\d{3,})(?![\d.])/g, text, 2, (match, m) => {
      if (!coordsOk(m[1], m[2])) { return; }
      const r = RULES["value.pii.coords"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: match,
        title: r.title, detail: r.detail, confidence: 0.85, capability: r.capability,
      }, ctx));
    });

    eachMatch(/\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]){11,30}\b/g, text, 2, (match) => {
      if (!ibanOk(match)) { return; }
      const r = RULES["value.pii.iban"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: match,
        title: r.title, detail: r.detail, confidence: 0.9, capability: r.capability,
      }, ctx));
    });

    eachMatch(/\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g, text, 2, (match) => {
      if (!ssnOk(match)) { return; }
      const r = RULES["value.pii.ssn"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: match,
        title: r.title, detail: r.detail, confidence: 0.85, capability: r.capability,
      }, ctx));
    });

    eachMatch(/(?<![\d])(?:\d[ -]?){12,18}\d(?![\d])/g, text, 2, (match) => {
      const digits = cardCandidate(match);
      if (!digits) { return; }
      const r = RULES["value.pii.card"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: match,
        title: r.title,
        detail: `${r.detail} ${digits.length} digits.`,
        confidence: 0.7,
        capability: r.capability,
      }, ctx));
    });
  };

  // ---------------------------------------------------------------- opaque
  // The shape test is shared with the rest of the extension, so an "opaque"
  // here means the same thing it means in the URL scanner. A UUID is a special
  // case: everybody has one, so it is low unless the parameter name says it is
  // a credential.
  const scanOpaque = (text, ctx, out) => {
    const v = EvilShared.trim(text);
    if (v.length < 20 || v.length > 4096) { return; }
    if (EvilShared.isHttp(v) || EMAIL_ONE.test(v)) { return; }
    if (EvilShared.jwtParts(v)) { return; }
    if (out.some((f) => f.category === "secret.literal")) { return; }
    if (out.some((f) => f.category === "pii" && /^value\.pii\./.test(f.rule))) { return; }
    const shape = EvilShared.opaqueShape(v);
    const uuid = UUID_V4.test(v) || UUID_ANY.test(v);
    if (!shape && !uuid) { return; }
    const r = RULES["value.opaque"];
    const hashLike = HEX_ONLY.test(v) && [32, 40, 64].includes(v.length);
    out.push(findingFrom({
      category: r.category,
      severity: uuid || hashLike ? "low" : r.severity,
      rule: r.id,
      value: v,
      title: uuid ? "UUID in a value" : hashLike ? "Hash-like value" : r.title,
      detail: uuid
        ? "A UUID. It is an identifier, not a credential; it matters when the surrounding parameter or the record says what it names."
        : hashLike
          ? "A hex string of a familiar hash length. It is probably a digest, which correlates equal values without revealing them."
          : r.detail,
      confidence: uuid ? 0.5 : hashLike ? 0.55 : 0.6,
      capability: r.capability,
    }, ctx));
  };

  // ---------------------------------------------------------------- value scan
  const printableRatio = (s) => {
    if (!s.length) { return 0; }
    let good = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c >= 160) { good++; }
    }
    return good / s.length;
  };

  const scanValueAt = (text, ctx, depth) => {
    const out = [];
    if (!text) { return out; }
    scanSecrets(text, ctx, out);
    scanJwt(text, ctx, out);
    scanPii(text, ctx, out);
    scanOpaque(text, ctx, out);

    // One percent-decoding pass catches a token that was encoded twice, which
    // is common in mail archives. The chain is recorded on the finding; the
    // raw value is still not.
    if (depth < 2 && text.length < 16384 && /%[0-9a-f]{2}/i.test(text)) {
      let decoded = "";
      try { decoded = decodeURIComponent(text); } catch { decoded = ""; }
      if (decoded && decoded !== text) {
        const next = { ...ctx, decodedFrom: [...(ctx.decodedFrom || []), "percent"] };
        for (const f of scanValueAt(decoded, next, depth + 1)) { out.push(f); }
      }
    }

    // A base64 value that decodes to readable text can hide an address or a
    // token. Only one layer is opened, and only when the result looks like
    // text rather than a picture or a compressed blob.
    if (depth < 1 && text.length >= 20 && text.length <= 4096) {
      const t = text.trim();
      if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(t) && !/^[0-9a-f]+$/i.test(t)) {
        const decoded = EvilShared.b64ToText(t);
        if (decoded && decoded !== t && printableRatio(decoded) > 0.9 && /@|https?:|AKIA|AIza|gh[pousr]_|xox|-----BEGIN/.test(decoded)) {
          const next = { ...ctx, decodedFrom: [...(ctx.decodedFrom || []), "base64"] };
          for (const f of scanValueAt(decoded, next, depth + 1)) { out.push(f); }
        }
      }
    }
    return out;
  };

  const scanValue = (value, ctx) => {
    if (!ctx || typeof ctx !== "object") { ctx = {}; }
    const raw = value === null || value === undefined ? "" : String(value);
    if (!raw.length) { return []; }
    const base = baseContext(ctx);
    const c = { ...ctx, ...base, param: ctx.param || base.param || "(value)" };
    const found = scanValueAt(raw.slice(0, 65536), c, 0);
    return sortFindings(dedupe(found));
  };

  // ---------------------------------------------------------------- params
  const PII_HIGH = new Set(["email", "mail", "phone", "msisdn", "ssn", "dob", "address", "firstname", "lastname", "first_name", "last_name", "full_name"]);
  const GENERIC_AUTH = new Set(["code", "key", "auth", "login", "magic", "ticket", "sig", "nonce"]);
  const PAGINATION = new Set(["page_token", "next_page_token", "next_token", "continuation_token", "cursor_token", "sync_token", "delta_token", "pagination_token", "scroll_token", "search_after", "page_cursor", "cursor"]);
  const COORD_NAMES = new Set(["lat", "latitude", "lon", "lng", "long", "longitude", "geo", "geolocation"]);

  const isPagination = (info) => PAGINATION.has(info.flat) || PAGINATION.has(info.joined) || info.segs.some((s) => PAGINATION.has(s));

  // A cloud finding needs to say what the link can do. The provider is either
  // in the sibling parameters (classifyUrl worked it out) or in the name
  // itself, which is enough for X-Amz-* and the other vendor-prefixed names.
  const providerFromName = (info) => {
    if (info.flat.startsWith("x-amz-") || info.flat === "awsaccesskeyid") { return "aws"; }
    if (info.flat.startsWith("x-goog-") || info.flat === "googleaccessid") { return "gcs"; }
    if (info.flat === "key-pair-id" || info.flat === "policy") { return "cloudfront"; }
    if (info.flat === "rlkey") { return "dropbox"; }
    if (info.flat === "usp") { return "drive"; }
    if (info.flat === "e" || info.flat === "download") { return "onedrive"; }
    if (info.flat === "authuser") { return "google-account"; }
    return "cloud";
  };

  const AZURE_PERMISSIONS = Object.freeze({
    r: "read", a: "add", c: "create", w: "write", d: "delete", l: "list", u: "update", p: "process", i: "immutable policy", t: "tag", f: "filter", m: "move", o: "ownership",
  });

  const azurePermissionWords = (sp) => String(sp || "").toLowerCase().split("").map((c) => AZURE_PERMISSIONS[c]).filter(Boolean);

  const cloudDetail = (provider, info, value, signed) => {
    const when = signed && signed.expiresAt ? ` It expires ${signed.expiresAt}.` : "";
    const perms = provider === "azure" && signed && signed.permissions && signed.permissions.length
      ? ` The permission letters allow: ${signed.permissions.join(", ")}.` : "";
    const session = provider === "aws" && signed && signed.session ? " X-Amz-Security-Token is present, so these are temporary session credentials; the session token is part of the capability." : "";
    switch (provider) {
      case "aws":
        return `An AWS Signature Version 4 URL. The signature is the authorization; anyone who has the link can perform the signed S3 or API operation as the signer until it expires, with no password.${when} X-Amz-Credential also names the access key ID, date, region and service, so the link identifies the account even after the signature dies.${session}`;
      case "gcs":
        return `A Google Cloud Storage signed URL. GoogleAccessId names the service account and Signature authorizes the request; anyone with the link can read or write the object according to the signed method until Expires.${when} It does not need a Google login.`;
      case "azure":
        return `An Azure shared access signature. sv, se, sp, sr and sig mean version, expiry, permissions, resource and signature.${when}${perms} Anyone with the query string can perform those operations on that blob, file, queue or table until it expires.`;
      case "cloudfront":
        return `A CloudFront signed URL. Key-Pair-Id names the signing key, Policy is the base64 access policy and Signature authorizes it.${when} Anyone can fetch the distribution's content with it until the policy expires.`;
      case "dropbox":
        return "A Dropbox shared-link key. rlkey grants access to the shared file or folder without a Dropbox login; it works until the link is revoked, and the archive does not show an expiry.";
      case "drive":
        return "A Google Drive sharing parameter. usp identifies a shared item and the link grants access to it without a Google login; the archive does not show an expiry.";
      case "onedrive":
        return "A OneDrive or SharePoint sharing token. e carries the share authorization and download=1 asks for the file itself; anyone with the link can fetch it until sharing is revoked.";
      case "google-account":
        return "authuser selects which signed-in Google account the link uses. On its own it is only an index; next to a Docs, Drive or Gmail link it says which account the link belongs to.";
      default:
        return `${RULES["param.cloud.signed"].detail}${when}`;
    }
  };

  const CLOUD_META = /^(?:x-amz-(?:algorithm|date|signedheaders)|x-goog-(?:algorithm|date|signedheaders)|sv|sr|st|sp)$/;

  const cloudSeverity = (info, signed) => {
    // Metadata fields describe the signature; they are not the capability.
    // They still matter in a signed link, but only the signature, the
    // credential and an expiry decide whether the link can do anything.
    if (CLOUD_META.test(info.flat)) { return "high"; }
    if (signed && signed.hasSignature) { return "critical"; }
    if (/signature|credential|security-token|policy|expires/.test(info.flat)) { return "critical"; }
    return "high";
  };

  const cloudFinding = (info, value, ctx) => {
    const signed = ctx.signed || null;
    const provider = (signed && signed.provider) || providerFromName(info);
    const severity = cloudSeverity(info, signed);
    const detail = cloudDetail(provider, info, value, signed);
    return findingFrom({
      category: "cloud.signed",
      severity,
      rule: "param.cloud.signed",
      value,
      param: ctx.param || info.flat || info.lower,
      title: provider === "aws" ? "Pre-signed AWS link" : provider === "gcs" ? "Pre-signed Google Cloud link" : provider === "azure" ? "Azure SAS token" : provider === "cloudfront" ? "CloudFront signed URL" : provider === "dropbox" ? "Dropbox shared-link key" : provider === "drive" ? "Google Drive share parameter" : provider === "onedrive" ? "OneDrive share token" : provider === "google-account" ? "Google account selector" : "Pre-signed cloud link",
      detail,
      confidence: 0.9,
      capability: RULES["param.cloud.signed"].capability,
      ...(signed && signed.expiresAt ? { expires: signed.expiresAt } : {}),
    }, ctx);
  };

  // The value rules run first. If a value is an address, the name rule for
  // "email" has nothing to add; if a value is a JWT, the token name rule is
  // still worth keeping because the two claims are different.
  const classifyParam = (param, value, ctx) => {
    if (!ctx || typeof ctx !== "object") { ctx = {}; }
    if (param && typeof param === "object" && !Array.isArray(param)) {
      const p = param;
      return classifyParam(p.name || p.param || "", p.value, { ...ctx, ...(p.ctx || {}) });
    }
    const name = String(param === null || param === undefined ? "" : param);
    const raw = value === null || value === undefined ? "" : String(value);
    const base = baseContext(ctx);
    const c = { ...ctx, ...base, param: name };
    if (!raw.length) { return []; }

    const info = splitName(name);
    const valueFindings = scanValue(raw, c);
    const out = valueFindings.slice();
    const have = (category) => out.some((f) => f.category === category);
    const haveRule = (prefix) => out.some((f) => String(f.rule).startsWith(prefix));

    if (!name || safeName(info)) { return sortFindings(dedupe(out)); }

    // Tracking is the quiet pack. It is allowed to sit beside a stronger
    // finding, because "who sent this" and "what can this do" are different
    // questions.
    if (trackingName(info)) {
      const r = RULES["param.tracking"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: raw, param: name,
        title: r.title, detail: r.detail, confidence: 0.9, capability: r.capability,
      }, c));
    }

    let authHandled = false;
    const state = isStateName(info);
    if (state) {
      const r = RULES["param.auth.state"];
      let severity = r.severity, confidence = 0.8;
      let detail = r.detail;
      if (!looksTokenLike(raw)) {
        severity = stepDown(severity, 1);
        confidence = 0.4;
        detail += " The value is short or ordinary-looking, so it may be page state rather than a CSRF token.";
      }
      if (looksPlaceholder(raw)) { severity = stepDown(severity, 2); confidence = 0.2; detail = "A placeholder-shaped value in a state parameter. The name is the only evidence."; }
      out.push(findingFrom({
        category: r.category, severity, rule: r.id, value: raw, param: name,
        title: r.title, detail, confidence, capability: r.capability,
      }, c));
      authHandled = true;
    }

    // Cloud first, because X-Amz-Signature also contains the word "signature"
    // and would otherwise be reported twice at two different severities.
    const cloudMatched = packMatches("param.cloud.signed", info);
    const cloudStrong = cloudStrongName(info);
    const cloudContext = !!(c.signed && c.signed.provider);
    if (cloudMatched && (cloudStrong || cloudContext)) {
      out.push(cloudFinding(info, raw, c));
      authHandled = true;
    }

    if (!authHandled && packMatches("param.auth.token", info)) {
      const r = RULES["param.auth.token"];
      let severity = r.severity, confidence = 0.85;
      let detail = r.detail;
      if (GENERIC_AUTH.has(info.flat) && !looksTokenLike(raw)) {
        severity = raw.length < 6 ? stepDown(severity, 2) : stepDown(severity, 1);
        confidence = 0.4;
        detail += " The value is short or ordinary-looking; the name alone is not proof of a live token.";
      }
      if (looksPlaceholder(raw)) {
        severity = stepDown(severity, 2);
        confidence = 0.2;
        detail = "A placeholder-shaped value in a credential parameter. It is a template or an example, not a working token.";
      }
      out.push(findingFrom({
        category: r.category, severity, rule: r.id, value: raw, param: name,
        title: r.title, detail, confidence, capability: r.capability,
      }, c));
    }

    if (packMatches("param.email.action", info)) {
      const r = RULES["param.email.action"];
      const tokenLike = looksTokenLike(raw);
      out.push(findingFrom({
        category: r.category,
        severity: tokenLike ? "high" : "medium",
        rule: r.id,
        value: raw,
        param: name,
        title: tokenLike ? "Mail action token" : "Mail action parameter",
        detail: tokenLike
          ? "The value has the shape of a one-time token. If the link is still live, it can change the subscription or the account without a password."
          : "The value looks like a flag or a page name, not a token. It selects the action; it does not by itself authorize it.",
        confidence: tokenLike ? 0.9 : 0.55,
        capability: r.capability,
      }, c));
    }

    if (packMatches("param.redirect", info)) {
      const r = RULES["param.redirect"];
      out.push(findingFrom({
        category: r.category, severity: r.severity, rule: r.id, value: raw, param: name,
        title: r.title, detail: r.detail, confidence: 0.7, capability: r.capability,
      }, c));
    }

    if (packMatches("param.pii", info)) {
      const r = RULES["param.pii"];
      const high = info.segs.some((s) => PII_HIGH.has(s)) || PII_HIGH.has(info.flat);
      // A value rule that already named the address or the number is better
      // evidence than the parameter's name. Do not repeat it.
      if (!have("pii") && !haveRule("value.pii.")) {
        out.push(findingFrom({
          category: r.category,
          severity: high ? "high" : "medium",
          rule: r.id,
          value: raw,
          param: name,
          title: high ? "Personal data in the query string" : "Account or order reference",
          detail: high
            ? r.detail
            : "The parameter names an account, a customer or an order. It may identify a person when combined with the service's records.",
          confidence: high ? 0.7 : 0.55,
          capability: r.capability,
        }, c));
      }
    }

    // Latitude and longitude are often split into two parameters, so the pair
    // rule in scanValue never sees them together. The names carry the meaning.
    if (COORD_NAMES.has(info.flat) || info.segs.some((s) => COORD_NAMES.has(s))) {
      const n = Number(raw);
      const ok = Number.isFinite(n) && ((/lon|lng|long/i.test(name) && Math.abs(n) <= 180) || (/lat/i.test(name) && Math.abs(n) <= 90));
      if (ok) {
        out.push(findingFrom({
          category: "pii", severity: "high", rule: "param.pii", value: raw, param: name,
          title: "Coordinate parameter",
          detail: "The parameter is half of a latitude/longitude pair. The value alone is a number; together with its sibling it points at a place.",
          confidence: 0.75, capability: capList(CAP.locate, CAP.identify),
        }, c));
      }
    }

    // Opaque is the fallback, not a second opinion. If a stronger rule already
    // explained the value, another row would only repeat it.
    if (!have("auth.token") && !have("auth.state") && !have("cloud.signed") && !have("secret.literal") && !have("email.action") && !have("redirect") && !have("pii") && !trackingName(info)) {
      const shape = EvilShared.opaqueShape(raw);
      const uuid = UUID_V4.test(raw) || UUID_ANY.test(raw);
      if (shape || uuid) {
        const r = RULES["param.id.opaque"];
        const authish = authishName(info);
        const pagination = isPagination(info);
        const hashLike = HEX_ONLY.test(raw) && [32, 40, 64].includes(raw.length);
        out.push(findingFrom({
          category: r.category,
          severity: authish ? "high" : uuid || hashLike || pagination ? "low" : "medium",
          rule: r.id,
          value: raw,
          param: name,
          title: uuid ? "UUID in a parameter" : authish ? "Opaque credential-shaped value" : r.title,
          detail: authish
            ? "The name is auth-ish and the value is long and high-entropy. That is the shape of a session reference or an API key, even though it is not a known vendor prefix."
            : uuid
              ? "A UUID. It is an identifier, not a credential; it matters when the parameter name or the record says what it names."
              : r.detail,
          confidence: authish ? 0.75 : uuid ? 0.5 : 0.6,
          capability: r.capability,
        }, c));
      }
    }

    // If any named rule explained this parameter, the generic "opaque value"
    // row is a duplicate. The specific row already carries the shape evidence.
    const explained = out.some((f) => f.rule !== "value.opaque");
    return sortFindings(dedupe(explained ? out.filter((f) => f.rule !== "value.opaque") : out));
  };
  // A small query parser for callers that only have a query string (headers,
  // nested URLs, the fragment). EvilUrls.parse is the primary parser; this is
  // the fallback and the header helper.
  const parsePairs = (query) => {
    const out = [];
    const s = String(query === null || query === undefined ? "" : query).replace(/^[?#]/, "");
    if (!s) { return out; }
    const cap = EvilShared.LIMITS.params;
    const dec = (x) => {
      const t = String(x).replace(/\+/g, " ");
      try { return decodeURIComponent(t); } catch { return t; }
    };
    for (const piece of s.split("&")) {
      if (!piece) { continue; }
      const eq = piece.indexOf("=");
      const rawName = eq >= 0 ? piece.slice(0, eq) : piece;
      const rawValue = eq >= 0 ? piece.slice(eq + 1) : "";
      out.push({ name: dec(rawName), value: dec(rawValue), rawName, rawValue });
      if (out.length >= cap) { break; }
    }
    return out;
  };

  const pairsOf = (parsed) => {
    const list = [];
    const params = parsed && Array.isArray(parsed.params) ? parsed.params : null;
    if (params && params.length) {
      for (const p of params) { list.push({ name: p.name, value: p.value, rawName: p.rawName, rawValue: p.rawValue }); }
    } else if (parsed && (parsed.query || parsed.search)) {
      list.push(...parsePairs(parsed.query || parsed.search));
    }
    const hash = parsed && Array.isArray(parsed.hashParams) ? parsed.hashParams : null;
    if (hash && hash.length) {
      for (const p of hash) { list.push({ name: p.name, value: p.value, rawName: p.rawName, rawValue: p.rawValue, hash: true }); }
    } else if (parsed && parsed.fragment) {
      for (const p of parsePairs(parsed.fragment)) { list.push({ ...p, hash: true }); }
    }
    return list.slice(0, EvilShared.LIMITS.params);
  };

  const hostMatches = (host, suffix) => host === suffix || host.endsWith(`.${suffix}`);

  const parseAwsDate = (s) => {
    const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(String(s || ""));
    if (!m) { return null; }
    const ms = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
    return Number.isFinite(ms) ? ms : null;
  };

  const isoWhen = (ms) => {
    if (!Number.isFinite(ms)) { return ""; }
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? "" : d.toISOString().slice(0, 19).replace("T", " ") + " UTC";
  };

  const expiryFromEpoch = (s) => {
    const n = Number(s);
    if (!Number.isFinite(n) || n <= 0) { return ""; }
    const ms = n > 1e12 ? n : n * 1000;
    return ms > 4102444800000 ? "" : isoWhen(ms);
  };

  const detectSigned = (parsed, pairs) => {
    const by = new Map();
    for (const p of pairs) {
      const k = EvilShared.lower(p.name);
      if (!by.has(k)) { by.set(k, []); }
      by.get(k).push(String(p.value || ""));
    }
    const one = (k) => (by.get(k) || [])[0] || "";
    const has = (k) => by.has(k) && (by.get(k) || []).some((v) => v !== "");
    const host = EvilShared.lower((parsed && parsed.host) || "");

    let provider = "";
    let hasSignature = false, hasExpiry = false, session = false;
    let expiresAt = "";
    let permissions = [];

    const aws = has("x-amz-signature") || has("x-amz-credential") || has("x-amz-algorithm") || has("x-amz-security-token");
    const cloudfront = has("key-pair-id") || (has("policy") && has("signature"));
    const gcs = has("googleaccessid") || has("x-goog-signature") || has("x-goog-credential") || hostMatches(host, "storage.googleapis.com");
    const azure = (has("sig") && (has("sv") || has("se") || has("sp") || has("sr") || has("st"))) || /(?:^|\.)(?:blob|file|queue|table|dfs)\.core\.windows\.net$/.test(host);
    const dropbox = has("rlkey");
    const drive = has("usp");
    const onedrive = has("e") && (has("download") || hostMatches(host, "1drv.ms") || hostMatches(host, "onedrive.live.com") || /sharepoint\.com$/.test(host));

    if (cloudfront) {
      provider = "cloudfront"; hasSignature = has("signature") || has("policy");
      expiresAt = expiryFromEpoch(one("expires"));
      hasExpiry = !!expiresAt;
      const policy = one("policy");
      if (!expiresAt && policy) {
        const json = EvilShared.tryJson(EvilShared.b64ToText(policy));
        const cond = json && json.Statement && json.Statement[0] && json.Statement[0].Condition;
        const less = cond && cond.DateLessThan && cond.DateLessThan["AWS:EpochTime"];
        expiresAt = expiryFromEpoch(less);
        hasExpiry = !!expiresAt;
      }
    } else if (aws) {
      provider = "aws"; hasSignature = has("x-amz-signature"); hasExpiry = has("x-amz-expires");
      const base = parseAwsDate(one("x-amz-date"));
      const seconds = Number(one("x-amz-expires"));
      if (Number.isFinite(base) && Number.isFinite(seconds) && seconds > 0) { expiresAt = isoWhen(base + seconds * 1000); }
      session = has("x-amz-security-token");
    } else if (gcs) {
      provider = "gcs"; hasSignature = has("signature") || has("x-goog-signature"); hasExpiry = has("expires") || has("x-goog-expires");
      expiresAt = expiryFromEpoch(one("expires") || one("x-goog-expires"));
    } else if (azure) {
      provider = "azure"; hasSignature = has("sig"); hasExpiry = has("se");
      const se = one("se");
      if (se) {
        const ms = Date.parse(se);
        if (Number.isFinite(ms)) { expiresAt = isoWhen(ms); }
      }
      permissions = azurePermissionWords(one("sp"));
    } else if (dropbox) {
      provider = "dropbox"; hasSignature = false;
    } else if (drive) {
      provider = "drive"; hasSignature = false;
    } else if (onedrive) {
      provider = "onedrive"; hasSignature = false;
    }

    if (!provider) { return null; }
    return { provider, hasSignature, hasExpiry, session, expiresAt, permissions };
  };

  // The parser is the primary caller, but tests and the UI sometimes hold only
  // a URL string or a WHATWG URL object. Turn either into the same parsed
  // fields instead of letting scheme, host and path quietly come back empty.
  const urlSearchPairs = (sp) => {
    const out = [];
    try { sp.forEach((value, name) => out.push({ name, value, rawName: name, rawValue: value })); }
    catch { /* an old URLSearchParams without forEach */ }
    return out;
  };

  const normalizeParsedUrl = (input) => {
    if (!input) { return null; }
    if (typeof input === "string") {
      const u = EvilShared.urlOf(input);
      if (!u) { return null; }
      return {
        href: u.href, scheme: EvilShared.lower(u.protocol.replace(/:$/, "")), host: EvilShared.lower(u.hostname).replace(/\.$/, ""),
        port: u.port, path: u.pathname, query: u.search.replace(/^\?/, ""), fragment: u.hash.replace(/^#/, ""),
        params: urlSearchPairs(u.searchParams), hashParams: [], valid: true,
      };
    }
    if (typeof input !== "object" || Array.isArray(input)) { return null; }
    const looksParsed = input.params !== undefined || input.hashParams !== undefined
      || input.query !== undefined || input.scheme !== undefined || input.path !== undefined || input.fragment !== undefined;
    if (looksParsed) { return input; }
    if (input instanceof URL || input.searchParams !== undefined || typeof input.protocol === "string") {
      const u = input instanceof URL ? input : EvilShared.urlOf(input.href || String(input));
      if (!u) { return input; }
      const hashParams = [];
      const frag = String(u.hash || "").replace(/^#\??/, "");
      if (frag && /(?:^|&)[^=&\s]+=/.test(frag)) {
        try { hashParams.push(...urlSearchPairs(new URLSearchParams(frag))); } catch { /* keep the raw fragment */ }
      }
      return {
        href: u.href, scheme: EvilShared.lower(u.protocol.replace(/:$/, "")), host: EvilShared.lower(u.hostname).replace(/\.$/, ""),
        port: u.port, path: u.pathname, query: u.search.replace(/^\?/, ""), fragment: u.hash.replace(/^#/, ""),
        params: urlSearchPairs(u.searchParams), hashParams, valid: true,
      };
    }
    return input;
  };

  const classifyUrl = (parsed, ctx) => {
    if (!ctx || typeof ctx !== "object") { ctx = {}; }
    const p = normalizeParsedUrl(parsed);
    if (!p || typeof p !== "object") { return []; }
    const pairs = pairsOf(p);
    if (!pairs.length) { return []; }
    const signed = detectSigned(p, pairs);
    const base = baseContext({ ...ctx, parsed: p });
    const c = { ...ctx, ...base, parsed: p, signed: signed || ctx.signed || null };
    const out = [];
    const names = new Map();
    for (const pair of pairs) {
      const name = String(pair.name === null || pair.name === undefined ? "" : pair.name);
      const value = String(pair.value === null || pair.value === undefined ? "" : pair.value);
      for (const f of classifyParam(name, value, { ...c, param: name })) {
        if (pair.hash) { f.decodedFrom = EvilShared.uniqBy([...(f.decodedFrom || []), "fragment"], (x) => x); }
        out.push(f);
      }
      const k = EvilShared.lower(name);
      if (!names.has(k)) { names.set(k, []); }
      names.get(k).push(value);
    }

    // Duplicate names are not a leak by themselves, but they make every other
    // finding ambiguous: the report may show one value while the server used
    // another. One row per repeated name is enough.
    for (const [name, values] of names) {
      if (values.length < 2) { continue; }
      const distinct = new Set(values).size;
      out.push(findingFrom({
        category: "param.anomaly",
        severity: "info",
        rule: "param.duplicate",
        value: "",
        valueLen: values.length,
        param: name,
        title: `The parameter "${nameFor(name)}" appears ${values.length} times`,
        detail: distinct > 1
          ? `The ${values.length} values disagree. A server that takes the first, the last or all of them can act on a different value than the one a reader notices.`
          : `The parameter is repeated with the same value ${values.length} times. Harmless on most servers, but it makes the request harder to read and to compare.`,
        confidence: 0.95,
        capability: capList(CAP.correlate),
      }, c));
    }

    return sortFindings(dedupe(out));
  };

  // ---------------------------------------------------------------- headers
  // Header rules are separate from parameter rules because the name is a
  // different vocabulary. "List-Unsubscribe" is not a query parameter, and a
  // DKIM selector is not a token even though it is long and specific.
  const SESSION_COOKIE = /session|sess|sid|auth|token|jwt|csrf|xsrf|logged[_-]?in|phpsessid|jsessionid|connect\.sid|laravel|django|rack\./i;
  const AUTH_KEY_HEADER = /^(?:x-)?(?:api[-_]?key|auth[-_]?token|access[-_]?token|csrf[-_]?token|xsrf[-_]?token|session[-_]?id|x-session-id|apikey)$/;
  const IP_HEADER = /^(?:x-originating-ip|x-forwarded-for|x-real-ip|x-client-ip|x-cluster-client-ip|forwarded|true-client-ip|cf-connecting-ip)$/;
  const DELIVERY_HEADER = /^(?:return-path|delivered-to|x-original-to|envelope-to|x-envelope-to|original-recipient|x-rcpt-to|x-recipient)$/;
  const ESP_HEADER = /^x-(?:mailgun|ses|amazonses|sendgrid|sg|campaign|campaignmonitor|cm|mailchimp|mc|mailjet|mj|klaviyo|kl|sfmc|exacttarget|ms|microsoft|google|gmail|fb|facebook|linkedin|twitter|vero|intercom|hubspot|hs|braze|iterable|postmark|sparkpost|mandrill|sendinblue|brevo|omnisend|constantcontact|cc|aweber|activecampaign|ac|convertkit|ck|drip|customerio|cio|mailerlite|ml|mailpoet|sendy|sendwithus|swu|mailtrain|listmonk|buttondown|substack)-/i;
  const ESP_HINT = /(?:recipient|rcpt|subscriber|contact|customer|member|audience|campaign|mailing|list|message|send|job|batch|delivery|click|open)/i;
  const ESP_ID = /(?:^|[-_])(?:id|token|key|hash|ref|uid|uuid|guid|email|address)$/i;

  const headerFinding = (fields, ctx) => findingFrom({ ...fields, source: { ...baseContext(ctx).source, header: fields.param || null } }, ctx);

  const angleItems = (value) => {
    const out = [];
    const v = String(value || "");
    eachMatch(/<([^<>]{1,2048})>/g, v, 6, (m, groups) => { if (groups[1]) { out.push(groups[1].trim()); } });
    if (!out.length) {
      for (const piece of v.split(",")) {
        const t = piece.trim().replace(/^<|>$/g, "");
        if (t) { out.push(t); }
      }
    }
    return out.slice(0, 4);
  };

  const tokenPairOf = (pairs) => {
    for (const p of pairs) {
      const info = splitName(p.name);
      const value = String(p.value || "");
      if (!value) { continue; }
      if (packMatches("param.auth.token", info) || packMatches("param.email.action", info) || packMatches("param.cloud.signed", info)) {
        return { name: p.name, value };
      }
      if (looksTokenLike(value)) { return { name: p.name, value }; }
    }
    return null;
  };

  const scanUnsubscribe = (name, value, ctx, out) => {
    const r = RULES["header.unsubscribe"];
    if (/^list-unsubscribe-post$/i.test(name)) {
      out.push(headerFinding({
        category: r.category, severity: "medium", rule: r.id, value, param: name,
        title: "One-click unsubscribe is enabled",
        detail: "The sender allows a POST to the List-Unsubscribe URL without a confirmation page. That makes the token in the other header a direct action, not just a mailto link.",
        confidence: 0.9, capability: r.capability,
      }, ctx));
      return;
    }
    for (const item of angleItems(value)) {
      const u = EvilShared.urlOf(item);
      if (!u) { continue; }
      if (u.protocol === "mailto:") {
        let address = "";
        try { address = decodeURIComponent(u.pathname || "").replace(/^\/+/, ""); } catch { address = String(u.pathname || "").replace(/^\/+/, ""); }
        const pairs = parsePairs(u.search);
        const subject = pairs.find((p) => /^subject$/i.test(p.name));
        if (emailOk(address)) {
          out.push(headerFinding({
            category: r.category, severity: "medium", rule: r.id, value: address, param: name,
            title: "Mailto unsubscribe address",
            detail: `The header asks for an email to ${roleEmail(address) ? "a role mailbox" : "a mailbox"}. It can unsubscribe the recipient, but it needs a message and does not carry a one-click token.${subject && /unsubscribe/i.test(subject.value) ? " The subject line asks for unsubscribe." : ""}`,
            confidence: 0.8, capability: capList(CAP.mail, CAP.unsubscribe),
          }, ctx));
        }
        continue;
      }
      if (!/^https?:$/.test(u.protocol)) { continue; }
      const pairs = parsePairs(u.search);
      let token = tokenPairOf(pairs);
      if (!token) {
        // Many unsubscribe links put the token in a path segment instead of a
        // query parameter. A long random-looking segment is the same capability.
        for (const rawSeg of String(u.pathname || "").split("/")) {
          if (!rawSeg) { continue; }
          let seg = rawSeg;
          try { seg = decodeURIComponent(rawSeg); } catch { /* keep the raw segment */ }
          if (looksTokenLike(seg) && seg.length >= 16) { token = { name: "path segment", value: seg }; break; }
        }
      }
      const target = token ? token.value : item;
      out.push(headerFinding({
        category: r.category, severity: "high", rule: r.id, value: target, param: name,
        title: token ? "One-click unsubscribe token" : "Unsubscribe link",
        detail: token
          ? `The link carries a token in "${nameFor(token.name)}". Anyone who has the message can unsubscribe the recipient, and some preference centres also reveal or change the address on the account. It is not fetched here.`
          : "The header carries an unsubscribe URL. It is a capability if the server accepts it without a login; the archive does not prove that, so the link is listed rather than used.",
        scheme: u.protocol.replace(/:$/, ""), host: u.hostname, path: u.pathname,
        confidence: token ? 0.9 : 0.65,
        capability: r.capability,
      }, ctx));
    }
  };

  const scanDkim = (name, value, ctx, out) => {
    const tags = {};
    eachMatch(/([a-z]+)\s*=\s*([^;]*)/gi, value, 40, (m, groups) => {
      const k = EvilShared.lower(groups[1] || "");
      if (k && !(k in tags)) { tags[k] = EvilShared.trim(groups[2] || ""); }
    });
    const d = tags.d || "", s = tags.s || "", i = tags.i || "";
    if (!d && !s && !i) { return; }
    const identity = i || [d, s].filter(Boolean).join(" / ");
    const shown = i && i.includes("@") ? EvilShared.maskEmail(i) : (i ? maskValue(i) : identity);
    const r = RULES["header.dkim"];
    out.push(headerFinding({
      category: r.category, severity: r.severity, rule: r.id, value: identity, param: name,
      title: r.title,
      detail: `The signature names ${d ? `the domain ${d}` : "a domain"}${s ? ` and the selector ${s}` : ""}${i ? `, with identity ${shown}` : ""}. The b= and bh= values are not shown; they are not reusable credentials, but they tie the message to a key.`,
      host: d, confidence: 0.85, capability: r.capability,
    }, ctx));
  };

  const scanArc = (name, value, ctx, out) => {
    const tags = {};
    eachMatch(/([a-z]+)\s*=\s*([^;]*)/gi, value, 40, (m, groups) => {
      const k = EvilShared.lower(groups[1] || "");
      if (k && !(k in tags)) { tags[k] = EvilShared.trim(groups[2] || ""); }
    });
    const d = tags.d || "", s = tags.s || "", i = tags.i || "";
    if (!d && !s) { return; }
    const r = RULES["header.arc"];
    out.push(headerFinding({
      category: r.category, severity: r.severity, rule: r.id, value: [i && `i=${i}`, d && `d=${d}`, s && `s=${s}`].filter(Boolean).join("; "),
      param: name,
      title: r.title,
      detail: `An ARC set records one forwarder's signature.${i ? ` Hop i=${i}.` : ""}${d ? ` Domain ${d}.` : ""}${s ? ` Selector ${s}.` : ""} It maps the path the message took through mailing infrastructure.`,
      host: d, confidence: 0.8, capability: r.capability,
    }, ctx));
  };

  // Three explicit parameters, not a defaulted third: callers inspect
  // fn.length to tell the (name, value, ctx) signature from (header, ctx).
  const scanHeader = (name, value, ctx) => {
    if (name && typeof name === "object" && !Array.isArray(name)) {
      const h = name;
      const next = value && typeof value === "object" ? value : ctx;
      return scanHeader(h.name || h.header || "", h.value !== undefined ? h.value : (h.raw !== undefined ? h.raw : ""), next);
    }
    if (!ctx || typeof ctx !== "object") { ctx = {}; }
    const headerName = EvilShared.lower(EvilShared.trim(name));
    const raw = value === null || value === undefined ? "" : String(value);
    if (!headerName || !raw.length) { return []; }
    const text = raw.slice(0, EvilShared.LIMITS.headerValue);
    const base = baseContext({ ...ctx, param: headerName });
    const c = { ...ctx, ...base, param: headerName };
    const out = [];

    // A secret in any header is a secret. PII is not treated that way, because
    // From:, To: and Received: are full of addresses by design; the rules
    // below decide which headers are evidence of a leak.
    const generic = scanValue(text, c).filter((f) => f.category === "secret.literal" || String(f.rule).startsWith("value.jwt"));
    for (const f of generic) { f.source = { ...f.source, header: headerName }; }
    out.push(...generic);
    const hasSecret = out.some((f) => f.category === "secret.literal");

    if (/^(?:authorization|proxy-authorization)$/.test(headerName) && !hasSecret) {
      const r = RULES["header.authorization"];
      out.push(headerFinding({
        category: r.category, severity: r.severity, rule: r.id, value: text, param: headerName,
        title: r.title,
        detail: "The header is meant to authenticate the request. The scheme is not one this scanner knows, but the value is still a credential and is still in the archive.",
        confidence: 0.8, capability: r.capability,
      }, c));
    }

    if (/^(?:cookie|set-cookie)$/.test(headerName)) {
      const r = RULES["header.cookie"];
      let seen = 0;
      for (const piece of text.split(";")) {
        if (seen >= 30) { break; }
        const eq = piece.indexOf("=");
        if (eq < 1) { continue; }
        const cookieName = EvilShared.trim(piece.slice(0, eq));
        const cookieValue = EvilShared.trim(piece.slice(eq + 1));
        if (!cookieValue || !SESSION_COOKIE.test(cookieName)) { continue; }
        seen++;
        out.push(headerFinding({
          category: r.category, severity: r.severity, rule: r.id, value: cookieValue, param: headerName,
          title: `Session cookie: ${nameFor(cookieName)}`,
          detail: "The cookie name is used for sessions. If the value is still live, presenting the cookie is a login; a request archive often keeps exactly the header a replay needs.",
          claim: cookieName, confidence: 0.9, capability: r.capability,
        }, c));
      }
    }

    if (AUTH_KEY_HEADER.test(headerName) && !hasSecret) {
      const r = RULES["header.auth-key"];
      out.push(headerFinding({
        category: r.category, severity: r.severity, rule: r.id, value: text, param: headerName,
        title: r.title,
        detail: "The header name says it carries an API key or a session token. Even a short value here is a credential, not a preference.",
        confidence: 0.9, capability: r.capability,
      }, c));
    }

    if (DELIVERY_HEADER.test(headerName)) {
      const r = RULES["header.address"];
      const addresses = [];
      eachMatch(EMAIL_RE, text, 3, (m) => { const s = m.replace(/[.,;:]+$/, ""); if (emailOk(s) && !addresses.includes(s)) { addresses.push(s); } });
      for (const address of addresses) {
        out.push(headerFinding({
          category: r.category, severity: r.severity, rule: r.id, value: address, param: headerName,
          title: r.title, detail: r.detail, confidence: 0.9, capability: r.capability,
        }, c));
      }
    }

    if (/^list-unsubscribe(?:-post)?$/.test(headerName)) {
      scanUnsubscribe(headerName, text, c, out);
    }

    if (headerName === "feedback-id") {
      const r = RULES["header.feedback"];
      const parts = text.split(":").map((x) => EvilShared.trim(x)).filter(Boolean);
      if (parts.length >= 1 && text.length >= 4 && !looksPlaceholder(text)) {
        out.push(headerFinding({
          category: r.category, severity: r.severity, rule: r.id, value: text, param: headerName,
          title: r.title, detail: `${r.detail} ${parts.length} field${parts.length === 1 ? "" : "s"}.`,
          confidence: 0.85, capability: r.capability,
        }, c));
      }
    }

    if (headerName === "dkim-signature") { scanDkim(headerName, text, c, out); }
    if (/^arc-(?:seal|message-signature|authentication-results)$/.test(headerName)) { scanArc(headerName, text, c, out); }

    if (IP_HEADER.test(headerName)) {
      const ips = scanValue(text, c).filter((f) => f.rule === "value.pii.ip");
      const r = RULES["header.ip"];
      for (const f of ips.slice(0, 4)) {
        out.push(headerFinding({
          category: r.category, severity: r.severity, rule: r.id, value: RAW.get(f) || "", param: headerName,
          title: r.title,
          detail: "The header records a client or forwarding address. It locates the connection, and next to a timestamp it narrows who sent the message.",
          confidence: 0.8, capability: r.capability,
        }, c));
      }
    }

    if (ESP_HEADER.test(headerName) && (ESP_HINT.test(headerName) || ESP_ID.test(headerName))) {
      const r = RULES["header.esp"];
      if (text.length >= 4 && !looksPlaceholder(text)) {
        const personal = /recipient|rcpt|subscriber|contact|customer|member|email/i.test(headerName);
        out.push(headerFinding({
          category: r.category, severity: personal ? "high" : "medium", rule: r.id, value: text, param: headerName,
          title: personal ? "Mail provider recipient identifier" : "Mail provider identifier",
          detail: personal
            ? "The X- header names a recipient inside the mailing provider. It ties the archive to a subscriber, often to an address or a profile ID."
            : "The X- header names a campaign, a send job or a message inside the mailing provider. It links the archive to a mailing and a sender account.",
          confidence: 0.8, capability: r.capability,
        }, c));
      }
    }

    return sortFindings(dedupe(out));
  };

  // ---------------------------------------------------------------- attachments
  // The attachment scanners read strings, not rendered documents. A PDF is not
  // parsed, an Office package is not unzipped, and a macro is not run; these
  // are the strings that survive when a file is opened as text.
  const textOf = (content) => {
    if (content === null || content === undefined) { return ""; }
    if (content instanceof Uint8Array) { return EvilShared.decode(content.subarray(0, EvilShared.LIMITS.attachment)); }
    if (content instanceof ArrayBuffer) { return EvilShared.decode(new Uint8Array(content).subarray(0, EvilShared.LIMITS.attachment)); }
    return String(content).slice(0, EvilShared.LIMITS.attachment);
  };

  const attachmentKind = (kind, name, text) => {
    const k = EvilShared.lower(`${kind || ""} ${name || ""}`);
    if (/\bpdf\b|\.pdf\b/.test(k) || /^\s*%PDF-/.test(text)) { return "pdf"; }
    if (/\b(?:rels|office|docx|xlsx|pptx|docm|xlsm|pptm)\b|\.rels\b|\.docx?\b|\.xlsx?\b|\.pptx?\b/.test(k) || /<Relationships\b/i.test(text)) { return "office"; }
    if (/\b(?:vcard|vcf)\b|\.vcf\b/.test(k) || /BEGIN:VCARD/i.test(text)) { return "vcard"; }
    if (/\b(?:ics|ical|calendar)\b|\.ics\b/.test(k) || /BEGIN:VCALENDAR/i.test(text)) { return "ics"; }
    if (/\b(?:zip|archive|jar)\b|\.zip\b/.test(k) || /^PK\x03\x04/.test(text)) { return "archive"; }
    if (/\b(?:url|webloc|shortcut|lnk)\b|\.(?:url|webloc|lnk)\b/.test(k) || /\[InternetShortcut\]/i.test(text)) { return "shortcut"; }
    return "text";
  };

  const attachmentFinding = (fields, ctx, kind) => findingFrom({
    category: "attachment.risk",
    param: fields.param || kind,
    ...fields,
    source: { ...baseContext(ctx).source, part: baseContext(ctx).source.part },
  }, ctx);

  const pdfUri = (raw, ctx, out) => {
    let value = raw.replace(/\\([()\\])/g, "$1").trim();
    if (!value) { return; }
    if (/^<</.test(value)) { return; }
    const u = EvilShared.urlOf(value);
    if (!u) {
      // A file path is still a target. It is less useful than a URL, but it
      // says the PDF wants to open something outside itself.
      if (/^[a-z]:\\|^\\\\|^\/[^/]/.test(value)) {
        out.push(attachmentFinding({
          rule: "attachment.pdf.uri", severity: "medium", value, param: "URI",
          title: "Local path inside a PDF", detail: "A /URI action points at a local path. Opening it can start a file or a share; the target is not followed here.",
          confidence: 0.6, capability: capList(CAP.callout, CAP.execute),
        }, ctx, "pdf"));
      }
      return;
    }
    if (!/^(?:https?|mailto):$/.test(u.protocol)) { return; }
    out.push(attachmentFinding({
      rule: "attachment.pdf.uri", severity: "medium", value, param: "URI",
      title: u.protocol === "mailto:" ? "Mail link inside a PDF" : "Link inside a PDF",
      detail: u.protocol === "mailto:"
        ? "A /URI action opens a mail composer with a fixed address. It identifies the sender's contact and invites a reply."
        : "A /URI action makes part of the page clickable. The target is not fetched here; it is listed so the link can be judged before the PDF is opened.",
      scheme: u.protocol.replace(/:$/, ""), host: u.hostname, path: u.pathname,
      confidence: 0.8, capability: capList(CAP.callout, CAP.redirect),
    }, ctx, "pdf"));
  };

  const scanPdf = (text, ctx, out) => {
    eachMatch(/\/URI\s*\(([^)]{1,2048})\)/g, text, 30, (m, groups) => { pdfUri(groups[1] || "", ctx, out); });
    eachMatch(/\/URI\s*<([0-9A-Fa-f\s]{2,4096})>/g, text, 10, (m, groups) => {
      const decoded = EvilShared.latin1(EvilShared.fromHex(groups[1] || ""));
      pdfUri(decoded, ctx, out);
    });
    const actions = [
      [/\/OpenAction\b/, "OpenAction", "high", "The document has an OpenAction, which runs when the file is opened."],
      [/\/AA\b/, "AA", "high", "The document has additional actions, which can run on open, close or page events."],
      [/\/JavaScript\b/, "JavaScript", "high", "The document contains JavaScript. A viewer that allows it can run code and read or send data."],
      [/\/JS\b/, "JS", "high", "The document contains a JavaScript action. A viewer that allows it can run code and read or send data."],
      [/\/Launch\b/, "Launch", "high", "A Launch action asks the viewer to start a program or open a file."],
      [/\/SubmitForm\b/, "SubmitForm", "high", "A SubmitForm action sends form data to a target when the form is submitted or opened."],
      [/\/RichMedia\b/, "RichMedia", "medium", "A RichMedia annotation can load external content inside the viewer."],
      [/\/EmbeddedFile\b/, "EmbeddedFile", "medium", "The PDF carries an embedded file. It is not extracted here; the name and type would need a separate look."],
    ];
    for (const [re, label, severity, detail] of actions) {
      if (!re.test(text)) { continue; }
      if (label === "JS" && /\/JavaScript\b/.test(text)) { continue; }
      out.push(attachmentFinding({
        rule: "attachment.pdf.action", severity, value: label, param: label,
        title: "PDF action that runs on open", detail,
        confidence: 0.85, capability: capList(CAP.execute, CAP.callout),
      }, ctx, "pdf"));
    }
  };

  const scanOffice = (text, ctx, out, name) => {
    eachMatch(/<\s*Relationship\b[^>]{0,4096}>/gi, text, 200, (tag) => {
      if (!/TargetMode\s*=\s*["']External["']/i.test(tag)) { return; }
      const m = /Target\s*=\s*["']([^"']{1,2048})["']/i.exec(tag);
      if (!m) { return; }
      const target = m[1].trim();
      const u = EvilShared.urlOf(target);
      const isFile = /^file:/i.test(target) || /^[a-z]:\\|^\\\\/i.test(target);
      out.push(attachmentFinding({
        rule: "attachment.office.external", severity: "high", value: target, param: "Relationship",
        title: isFile ? "Office file points at a local path" : "Office file points outside the document",
        detail: isFile
          ? "An external relationship names a local file or a UNC share. Opening the document can make Office look for it, which reveals the host and may load content from the network."
          : "An external relationship names a remote target. Opening the document can make Office fetch it, which tells the host that the file was opened and can deliver a remote payload.",
        scheme: u ? u.protocol.replace(/:$/, "") : "", host: u ? u.hostname : "", path: u ? u.pathname : "",
        confidence: 0.9, capability: capList(CAP.callout, CAP.execute),
      }, ctx, "office"));
    });
    if (/vbaProject|macroEnabled|vbaProjectSignature/i.test(text) || /\.(?:docm|xlsm|pptm)\b/i.test(name || "")) {
      out.push(attachmentFinding({
        rule: "attachment.office.macro", severity: "high", value: "vbaProject", param: "macro",
        title: "Office file mentions a macro project",
        detail: "The strings mention a VBA project or the file name uses a macro-enabled extension. Macros are code; a document that carries one can run when the user enables content.",
        confidence: 0.85, capability: capList(CAP.execute),
      }, ctx, "office"));
    }
  };

  const unfold = (text) => String(text || "").replace(/\r\n[ \t]/g, "").replace(/\n[ \t]/g, "").replace(/\r[ \t]/g, "");

  const scanVcard = (text, ctx, out) => {
    const lines = unfold(text).split(/\r\n|\r|\n/);
    let n = 0;
    for (const line of lines) {
      if (n >= 16) { break; }
      const colon = line.indexOf(":");
      if (colon < 1) { continue; }
      const left = line.slice(0, colon);
      const value = line.slice(colon + 1).trim();
      if (!value) { continue; }
      const prop = left.split(";")[0].split(".").pop().toUpperCase();
      if (prop === "EMAIL") {
        const address = value.replace(/^mailto:/i, "");
        if (!emailOk(address)) { continue; }
        n++;
        out.push(attachmentFinding({
          rule: "attachment.vcard", severity: "medium", value: address, param: "EMAIL",
          title: "Contact email in a vCard", detail: "The contact card carries an address. It is easy to import into another address book and to use for targeting.",
          confidence: 0.9, capability: capList(CAP.identify),
        }, ctx, "vcard"));
      } else if (prop === "TEL") {
        n++;
        out.push(attachmentFinding({
          rule: "attachment.vcard", severity: "medium", value, param: "TEL",
          title: "Phone number in a vCard", detail: "The contact card carries a phone number. It identifies a subscriber and is usable for calls and messages.",
          confidence: 0.8, capability: capList(CAP.identify),
        }, ctx, "vcard"));
      } else if (prop === "URL" || prop === "PHOTO") {
        const u = EvilShared.urlOf(value);
        if (!u || !/^https?:$/.test(u.protocol)) { continue; }
        n++;
        out.push(attachmentFinding({
          rule: "attachment.vcard", severity: "medium", value, param: prop,
          title: prop === "PHOTO" ? "Photo URL in a vCard" : "Link in a vCard",
          detail: "The contact card points at an external resource. Opening the card or the link calls out to the host, and a photo may identify the person.",
          scheme: u.protocol.replace(/:$/, ""), host: u.hostname, path: u.pathname,
          confidence: 0.75, capability: capList(CAP.identify, CAP.callout),
        }, ctx, "vcard"));
      } else if (prop === "GEO") {
        n++;
        out.push(attachmentFinding({
          rule: "attachment.vcard", severity: "high", value, param: "GEO",
          title: "Coordinates in a vCard", detail: "The contact card carries a location. It points at a place on the ground, often a home or a workplace.",
          confidence: 0.85, capability: capList(CAP.locate, CAP.identify),
        }, ctx, "vcard"));
      } else if (prop === "ADR") {
        n++;
        out.push(attachmentFinding({
          rule: "attachment.vcard", severity: "medium", value, param: "ADR",
          title: "Postal address in a vCard", detail: "The contact card carries a postal address. It identifies where a person lives or works.",
          confidence: 0.8, capability: capList(CAP.identify, CAP.locate),
        }, ctx, "vcard"));
      }
    }
  };

  const scanIcs = (text, ctx, out) => {
    const lines = unfold(text).split(/\r\n|\r|\n/);
    let n = 0;
    for (const line of lines) {
      if (n >= 20) { break; }
      const colon = line.indexOf(":");
      if (colon < 1) { continue; }
      const left = line.slice(0, colon);
      const value = line.slice(colon + 1).trim();
      if (!value) { continue; }
      const prop = left.split(";")[0].split(".").pop().toUpperCase();
      if (prop === "URL") {
        const u = EvilShared.urlOf(value);
        if (!u || !/^https?:$/.test(u.protocol)) { continue; }
        n++;
        out.push(attachmentFinding({
          rule: "attachment.ics", severity: "medium", value, param: "URL",
          title: "Link in a calendar invite", detail: "The invite points at an external page. Opening the invite or the link calls out to the host and can confirm that the recipient opened it.",
          scheme: u.protocol.replace(/:$/, ""), host: u.hostname, path: u.pathname,
          confidence: 0.8, capability: capList(CAP.callout, CAP.track),
        }, ctx, "ics"));
      } else if (prop === "ATTACH") {
        const u = EvilShared.urlOf(value);
        if (!u) { continue; }
        n++;
        out.push(attachmentFinding({
          rule: "attachment.ics", severity: "high", value, param: "ATTACH",
          title: "Calendar invite asks the client to fetch an attachment",
          detail: "An ATTACH property with a URL makes the calendar client request the target. It is a callout that can confirm the invite was opened and deliver a file.",
          scheme: u.protocol.replace(/:$/, ""), host: u.hostname, path: u.pathname,
          confidence: 0.85, capability: capList(CAP.callout, CAP.execute),
        }, ctx, "ics"));
      } else if (prop === "ATTENDEE" || prop === "ORGANIZER") {
        const address = value.replace(/^mailto:/i, "");
        if (!emailOk(address)) { continue; }
        n++;
        out.push(attachmentFinding({
          rule: "attachment.ics", severity: "medium", value: address, param: prop,
          title: prop === "ORGANIZER" ? "Organizer address in a calendar invite" : "Attendee address in a calendar invite",
          detail: "The invite names a person. It is a direct identifier and shows who was expected to attend.",
          confidence: 0.9, capability: capList(CAP.identify),
        }, ctx, "ics"));
      } else if (prop === "GEO") {
        n++;
        out.push(attachmentFinding({
          rule: "attachment.ics", severity: "high", value, param: "GEO",
          title: "Coordinates in a calendar invite", detail: "The invite carries a location. It points at a place on the ground, often a home or a workplace.",
          confidence: 0.85, capability: capList(CAP.locate, CAP.identify),
        }, ctx, "ics"));
      } else if (prop === "LOCATION") {
        n++;
        out.push(attachmentFinding({
          rule: "attachment.ics", severity: "low", value, param: "LOCATION",
          title: "Location in a calendar invite", detail: "The invite names a place. It may be a room, an address or a person's home, depending on how the event was written.",
          confidence: 0.6, capability: capList(CAP.locate, CAP.identify),
        }, ctx, "ics"));
      }
    }
  };

  const scanArchive = (text, ctx, out) => {
    const seen = new Set();
    eachMatch(/[A-Za-z0-9][A-Za-z0-9._ -]{0,120}\.(?:url|webloc|lnk|scf|website|desktop)\b/gi, text, 40, (m) => {
      const key = EvilShared.lower(m);
      if (seen.has(key)) { return; }
      seen.add(key);
      out.push(attachmentFinding({
        rule: "attachment.archive.shortcut", severity: "high", value: m, param: "archive",
        title: "Archive contains an internet shortcut",
        detail: "A shortcut file inside an archive opens a target when double-clicked. It is a common way to turn a harmless-looking download into a trip to a stranger's site; the archive is not unpacked here.",
        confidence: 0.85, capability: capList(CAP.callout, CAP.execute),
      }, ctx, "archive"));
    });
  };

  const scanShortcut = (text, ctx, out) => {
    const m = /^\s*URL\s*=\s*(.+)$/im.exec(text);
    const target = m ? m[1].trim() : "";
    if (!target) { return; }
    const u = EvilShared.urlOf(target);
    out.push(attachmentFinding({
      rule: "attachment.shortcut", severity: "high", value: target, param: "URL",
      title: "Internet shortcut file",
      detail: "The file is a shortcut, not a document. Opening it sends the browser or the shell to the URL it names; the target is not fetched here.",
      scheme: u ? u.protocol.replace(/:$/, "") : "", host: u ? u.hostname : "", path: u ? u.pathname : "",
      confidence: 0.9, capability: capList(CAP.callout),
    }, ctx, "shortcut"));
  };

  const scanAttachment = (kind, content, ctx) => {
    let k = kind, body = content;
    let c0 = ctx && typeof ctx === "object" ? ctx : {};
    // A caller may hand over an EvilMime Part or a { part } wrapper instead of
    // (kind, content, ctx). Normalize that here so the scanner reads the same
    // attachment whichever shape the orchestrator used.
    if (kind && typeof kind === "object" && !(kind instanceof Uint8Array) && !(kind instanceof ArrayBuffer)) {
      let p = kind;
      if (kind.part && typeof kind.part === "object" && !kind.headers && !kind.contentType && !kind.body && !kind.text) {
        p = kind.part;
        if (content && typeof content === "object") { c0 = content; }
      } else if (content && typeof content === "object" && ctx === undefined) {
        c0 = content;
      }
      const ct = p.contentType && typeof p.contentType === "object" ? p.contentType : {};
      const disp = p.disposition && typeof p.disposition === "object" ? p.disposition : {};
      const cparams = ct.params && typeof ct.params === "object" ? ct.params : {};
      const dparams = disp.params && typeof disp.params === "object" ? disp.params : {};
      const name = clean(dparams.filename || cparams.name || dparams.name || p.filename || p.name || "", 240);
      const id = p.id ? clean(p.id, 120) : "";
      const depth = Number.isFinite(p.depth) ? p.depth : (Number.isFinite(c0.mimeDepth) ? c0.mimeDepth : 0);
      const encoding = clean(p.transferEncoding || c0.encoding || "", 60);
      const offset = Number.isFinite(p.offset) ? p.offset : (Number.isFinite(c0.offset) ? c0.offset : null);
      const next = { ...c0, name: c0.name || name };
      if (id) {
        if (next.partId === undefined) { next.partId = id; }
        if (next.part === undefined || next.part === null) { next.part = next.partId || id; }
        if (!next.source || typeof next.source !== "object") {
          next.source = { part: next.partId || id, header: null, offset, mimeDepth: depth, encoding };
        }
      }
      if (next.mimeDepth === undefined) { next.mimeDepth = depth; }
      if (!next.encoding) { next.encoding = encoding; }
      if (next.offset === undefined) { next.offset = offset; }
      const mime = clean(ct.mime || p.mime || p.type || "", 160);
      k = clean(`${mime} ${name}`, 400);
      if (p.body !== undefined && p.body !== null && (typeof p.body !== "object" || p.body.length > 0)) {
        body = p.body;
      } else if (typeof p.text === "string" && p.text.length) {
        body = p.text;
      } else {
        body = p.body !== undefined && p.body !== null ? p.body : (p.text || "");
      }
      c0 = next;
    }
    if (!c0 || typeof c0 !== "object") { c0 = {}; }
    const text = textOf(body);
    if (!text) { return []; }
    const name = String(c0.name || c0.filename || "");
    const ak = attachmentKind(k, name, text);
    const c = { ...c0, ...baseContext({ ...c0, name, param: c0.param || name || ak }), param: c0.param || name || ak };
    const out = [];
    if (ak === "pdf") { scanPdf(text, c, out); }
    else if (ak === "office") { scanOffice(text, c, out, name); }
    else if (ak === "vcard") { scanVcard(text, c, out); }
    else if (ak === "ics") { scanIcs(text, c, out); }
    else if (ak === "archive") { scanArchive(text, c, out); }
    else if (ak === "shortcut") { scanShortcut(text, c, out); }
    // A file can be more than its extension claims. A PDF named .dat still has
    // /URI strings; the signature check above catches the obvious ones.
    if (ak !== "pdf" && /^\s*%PDF-/.test(text)) { scanPdf(text, c, out); }
    return sortFindings(dedupe(out));
  };

  // ---------------------------------------------------------------- lists
  // Dedupe is deliberately narrower than EvilShared.dedupeFindings: the mail
  // report wants the same rule, parameter, value and source to collapse, but
  // it wants two different values in the same parameter to stay separate.
  const dedupeKey = (f) => [
    f.rule,
    f.param,
    f.valueHash,
    f.source ? f.source.part : "",
    f.source ? f.source.header : "",
    f.source ? f.source.offset : "",
  ].join("\u0001");

  const dedupe = (list) => {
    const out = new Map();
    for (const f of Array.isArray(list) ? list : []) {
      if (!f || typeof f !== "object") { continue; }
      const k = dedupeKey(f);
      const old = out.get(k);
      if (!old) { out.set(k, f); }
      else if (rank(f.severity) < rank(old.severity)) { out.set(k, f); }
      if (out.size >= EvilShared.LIMITS.findings) { break; }
    }
    return [...out.values()].slice(0, EvilShared.LIMITS.findings);
  };

  const sortFindings = (list) => (Array.isArray(list) ? list : [])
    .slice()
    .sort((a, b) => rank(a.severity) - rank(b.severity)
      || String(a.category).localeCompare(String(b.category))
      || String(a.param || "").localeCompare(String(b.param || ""))
      || String(a.rule || "").localeCompare(String(b.rule || "")))
    .slice(0, EvilShared.LIMITS.findings);

  // The fallback capabilities are for a finding made by hand, without the
  // catalogue's capability list. They are intentionally conservative.
  const fallbackCaps = (f) => {
    switch (f.category) {
      case "auth.token":
      case "auth.state": return [CAP.login];
      case "cloud.signed": return [CAP.download];
      case "email.action": return [CAP.mail];
      case "redirect": return [CAP.redirect];
      case "pii": return [CAP.identify];
      case "tracking": return [CAP.track];
      case "id.opaque": return [CAP.correlate];
      case "secret.literal": return /jwt|bearer|basic/.test(f.rule) ? [CAP.login] : [CAP.act];
      case "header.leak": return /cookie|authorization|auth-key/.test(f.rule) ? [CAP.login] : [CAP.identify];
      case "attachment.risk": return [CAP.callout];
      default: return [];
    }
  };

  const summarize = (list) => {
    const findings = Array.isArray(list) ? list.filter((f) => f && typeof f === "object") : [];
    const severity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const category = {};
    const caps = new Map();
    for (const f of findings) {
      if (f.severity in severity) { severity[f.severity]++; }
      category[f.category || "unknown"] = (category[f.category || "unknown"] || 0) + 1;
      const labels = Array.isArray(f.capability) && f.capability.length ? f.capability : fallbackCaps(f);
      for (const label of labels) {
        const old = caps.get(label) || { label, count: 0, severity: "info", categories: new Set() };
        old.count++;
        if (rank(f.severity) < rank(old.severity)) { old.severity = f.severity; }
        old.categories.add(f.category || "unknown");
        caps.set(label, old);
      }
    }
    const capabilities = [...caps.values()]
      .map((c) => ({ label: c.label, count: c.count, severity: c.severity, categories: [...c.categories].sort() }))
      .sort((a, b) => rank(a.severity) - rank(b.severity) || b.count - a.count || a.label.localeCompare(b.label));
    const total = findings.length;
    const worst = sortFindings(findings)[0];
    const headline = total === 0
      ? "No findings."
      : `${total} finding${total === 1 ? "" : "s"}: ${severity.critical} critical, ${severity.high} high, ${severity.medium} medium.${worst ? ` Worst: ${worst.title}.` : ""}`;
    return {
      total,
      capped: total >= EvilShared.LIMITS.findings,
      severity,
      category,
      capabilities,
      top: capabilities.slice(0, 6),
      headline: EvilShared.visible(headline, 260),
    };
  };

  // ---------------------------------------------------------------- export
  const VERSION = "1.0.0";

  return Object.freeze({
    VERSION,
    // required
    classifyParam, classifyUrl, scanValue, scanHeader, scanAttachment,
    makeFinding, maskValue, hashValue, hashValueSync, hashFindings, reveal,
    sortFindings, dedupe, summarize, RULES, RULES_BY_CATEGORY,
    // useful to the other modules and to tests
    splitName, looksTokenLike, looksPlaceholder, safeName, authishName,
    parsePairs, detectSigned, baseContext, attachmentKind,
  });
})();






