/// <reference types="@raycast/api">

/* 🚧 🚧 🚧
 * This file is auto-generated from the extension's manifest.
 * Do not modify manually. Instead, update the `package.json` file.
 * 🚧 🚧 🚧 */

/* eslint-disable @typescript-eslint/ban-types */

type ExtensionPreferences = {
  /** Keychain Service Name - Primary macOS Keychain service name where secrets are stored. */
  "keychainService": string,
  /** Configuration Directory - Directory holding non-secret variable registries and audit metadata. */
  "configDirectory": string
}

/** Preferences accessible in all the extension's commands */
declare type Preferences = ExtensionPreferences

declare namespace Preferences {
  /** Preferences accessible in the `manage-entries` command */
  export type ManageEntries = ExtensionPreferences & {}
  /** Preferences accessible in the `add-entry` command */
  export type AddEntry = ExtensionPreferences & {}
  /** Preferences accessible in the `sync-targets` command */
  export type SyncTargets = ExtensionPreferences & {}
}

declare namespace Arguments {
  /** Arguments passed to the `manage-entries` command */
  export type ManageEntries = {}
  /** Arguments passed to the `add-entry` command */
  export type AddEntry = {}
  /** Arguments passed to the `sync-targets` command */
  export type SyncTargets = {}
}

