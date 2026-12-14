# Staff-Auth
An [Ory Hydra](https://github.com/ory/hydra) authentication and authorization provider.

> [!CAUTION]
> This server implements no rate limiting on its own, make sure rate limiting is configured in your reverse proxy, specifically on `/login`.

## Building
JVM: `./gradlew shadowJar`\
GraalVM Native: `./gradlew nativeCompile`

## Configuration
Copy [application.yml.example](application.yml.example), rename it to whatever you like, fill it in and run the server binary with `MICRONAUT_CONFIG_FILES=path/to/your/application.yml`.

## Initial setup
Run the server binary with `--initialSetup.adminUuid=your-uuid-here --initialSetup.adminEmail=your-email-here`.

## Reverse proxy
- Set `micronaut.server.client-address-header` (e.g. `X-Forwarded-For`) and have the proxy overwrite it. The Minecraft IP check uses it.
- Set `micronaut.server.host-resolution.protocol-header: X-Forwarded-Proto` so the OAuth `redirect_uri` is `https://`.
- Don't use `micronaut.server.context-path`, the OAuth login/callback routes ignore it. Strip the prefix in the proxy instead and also proxy `/oauth/` to Staff-Auth.

## Signing out
Signing out of Staff-Auth, or of any app whose sign-out goes to Hydra's logout, ends the person's sessions in every app.
- Set Hydra's `urls.post_logout_redirect` to this server's `/logout` (behind the proxy, e.g. `https://staff-auth.example/api/logout`).
- Every sign-in sets an HttpOnly cookie, `__Host-staffauth_signout`, valid for 90 days, as long as the apps' sessions. It names the person and is signed with a key derived from `micronaut.security.oauth2.clients.staffauth.client-secret`. `/logout` ends the sessions of the person it names, even after the 15-minute (or remember-me) sign-in session has ended and when the app sends no `id_token_hint`. The cookie cannot sign anyone in.
- Apps notice the ended sessions through their revoked tokens.

## Removing users
Deactivating a user pauses their access; reactivating restores it. Deleting a user keeps their Staff-Auth UUID (the subject apps know them by) with their Minecraft account, so adding the same Minecraft account again gives it back and the person finds their old app accounts. It is kept with the Minecraft account the user has when deleted, so correct a wrong Minecraft account before deleting.
