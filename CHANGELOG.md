# Changelog

## [0.0.16] - 2026-12-09

### Fixed

- **No more error logs for users who simply belong to another collection.** When several auth collections share one SSO cookie (for example `adminUsers` with sign-up closed and `appUsers`), every request from an ordinary app user made the admin strategy log `Strategy error for adminUsers: Error: Sign-up is not allowed` since 0.0.15. A valid session with no user in a collection that is closed to sign-up is now a quiet non-match, as it was in 0.0.14: the strategy returns no user and the next strategy can claim the identity. This applies to both email-based and linked-account collections.
- Nothing about who may sign in has changed. Closed sign-up still never creates or binds a user, the login endpoint still redirects with `error=signup_disabled`, and `onError` still runs there. Every other strategy rejection or failure (database errors, revoked or unverified identities, missing subject) is logged exactly as before.

### Changed

- The email lookup for email-based collections no longer runs a separate pagination count query, saving one database statement per collection on every authenticated request.

## [0.0.15] - 2026-11-13

- Add opt-in App/Admin account collections and stable centralized SSO identity binding.
- Preserve existing email-based consumers unless linked-account mode is configured.
- Enforce binding, revocation, closed signup and realm ownership consistently across strategy, login, session and user-info paths.
- Prevent native JWT fallback from authenticating linked collections while preserving unrelated local authentication.
- Add transaction/race regression coverage on disposable MongoDB and PostgreSQL, and exclude test fixtures from published artifacts.
- Run CI on Node 24 with explicit job/step deadlines and real-adapter checks.

All notable changes to this project will be documented in this file.

## [0.0.14] - 2026-03-06

### Changed

- Bump Payload CMS and related dependencies from 3.70.0 to 3.79.0.
- Error logging in authentication strategy and endpoints now runs in all environments, not just development.

## [0.0.12] - 2026-01-08

### Fixed

- **Multi-collection authentication**: Session endpoints now correctly return users from their own collection instead of the first-matched collection. Previously, when multiple `authPlugin` instances were configured (e.g., `adminUsers` + `appUsers`), calling `/api/app/auth/session` could incorrectly return users from `adminUsers`.

- **Field mappings for non-primary collections**: SSO data (name, firstName, lastName, profilePictureUrl, emailVerified, lastLoginAt) is now properly synced to all collection user records via their respective session endpoints, not just the first collection's users.

### Changed

- Authentication strategy names are now unique per collection (`sso-cookie-${collectionSlug}`) instead of the generic `sso-cookie`. This improves debugging and prevents strategy conflicts in multi-collection setups.

- Updated minimum Node.js requirement to `>=22.0.0` for compatibility with latest dependencies.

## [0.0.11] - 2025-12-05

### Added

- Added `fieldMappings` to `SSOProviderConfig` for mapping SSO response fields to user collection fields.

## [0.0.10] - 2025-12-05

### Fixed

- Fixed `/api/users/me` endpoint to only return user info for admin collections. Non-admin users now correctly receive a null user response.

## [0.0.9] - 2025-12-05

### Fixed

- Fixed auth loop for new users when `allowSignUp: true`. Users are now correctly created and authenticated on first login.

## [0.0.8] - 2025-12-05

### Fixed

- Resolved Payload admin bar issue causing errors on page load.

## [0.0.7] - 2025-12-05

### Added

- Support for the PayloadCMS AdminBar. Added `/api/users/me` endpoint for compatibility with Payload's admin bar which expects this endpoint to exist.

## [0.0.6] - 2025-12-05

### Fixed

- Fixed `emailVerified` and `lastLoginAt` fields not updating on subsequent logins.

## [0.0.5] - 2025-12-05

### Changed

- Internal improvements and bug fixes.

## [0.0.4] - 2025-12-05

### Added

- Added `emailVerified` status field support.
- Added `lastLoginAt` datetime field support.

## [0.0.3] - 2025-12-02

### Added

- Plugin now provides login/logout buttons with minimal required configuration.

### Security

- Patched CVE-2025-55182 (React RSC & Next.js vulnerability).

## [0.0.2] - 2025-12-02

### Added

- GitHub Actions release workflow.

## [0.0.1] - 2025-12-02

### Added

- Initial release with core SSO cookie authentication functionality.
- Cookie-based authentication from external SSO systems.
- JWT verification with configurable secret.
- Support for both admin panel and frontend authentication.
- Automatic user creation with configurable sign-up policy.
- Session validation via external API or JWT verification.
- TypeScript support with full type definitions.
