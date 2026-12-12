// Copyright 2026 Jesse Armando Martinez Junior
// Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
// Run from the repository root: node examples/example.mjs

import {
  backupPlan,
  presignFlags,
  scoreChecklist,
  verifyAddress,
} from "../js/wallet-checklist.js";

console.log(JSON.stringify(scoreChecklist({
  offline_backup_exists: true,
  device_lock_enabled: true,
  hot_cold_separation: "unknown",
}), null, 2));
console.log(JSON.stringify(
  verifyAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), null, 2));
console.log(JSON.stringify(presignFlags({
  to: "11111111111111111111111111111111",
  recipientIsNew: true,
}), null, 2));
console.log(JSON.stringify(backupPlan({
  copies: 2, locations: ["home safe", "bank box"],
}), null, 2));
