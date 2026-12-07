# Current preset

This describes the packaged result, including changes that supersede earlier research scripts.

## Survival

- 100 rounds for every difficulty. Original authored upgrade budgets are retained; later rounds follow the chosen −30%, +40%, +20% cycle. Formation-selection ranges stay within populated source pools. Formation candidates are not removed after selection.
- Solo enemy budget allocation uses a maximum displayed level of `min(99,9+wave)`. Existing over-cap squads are not downgraded. If all candidates hit the cap, excess budget remains unspent. Budgets themselves are unchanged by the cap.
- Original Survival income settings, including their normal cap, are restored. The earlier uncapped +200-per-round income experiment is **not active**.
- Per-unit durability is unlimited across difficulties. The original difficulty flags remain: off on the easiest difficulty, on for the others. Disabling the rules popup does not change those flags.
- Solo starts with 16,000 commander HP (original 4,000 × 4). Co-op keeps its previously modified 30,000 HP per player.
- Solo uses Practice-style officer/starting-army selection, with one opening reroll. The earlier waiting-for-opponent issue is fixed.
- Solo gets one base reinforcement reroll per round, with the existing active +1 reroll card available throughout the run. Earlier 1,000-reroll settings are superseded.
- Unit drops occur on rounds 2, 5, 8, …, 98. Later entries reuse the round-17 unit pool; the level-9 Experimental Death Knell package is also extended to rounds 11,14,17,…,98.
- The first unit-drop slot picks an eligible battlefield unit type with equal odds, then one of that type's eligible packages. It falls back to normal selection if none qualify. The other three slots keep normal selection.
- Initial unit-upgrade variant filtering is removed, allowing the enabled variants to remain candidates. Ownership and `preventUnitReinforcements` restrictions were disabled where requested.
- Equipment Expansion is guaranteed among regular choices until selected. Its one-time effect remains one-time.
- Experimental Death Knell is repeatable and grants its unit on each selection. Normal Death Knell's existing unit-drop entries are repeatable; this does not create a new ordinary reinforcement card.
- Late unit-drop cards have corrected localization. Individual unit specialists and Cost Control Specialist are removed from starting/reinforcement choices; Elite is enabled and Missile is disabled for Survival.
- Wave promotion batching preserves the native budget/upgrade logic but suppresses intermediate rebuilds and promotion visuals during generation, rebuilding each changed squad at its final level.

## Levels and XP

- Players and enemies can reach level 99. Relevant stat and technology bonus tables extend through 99, preserving original levels 1–9. Level-dependent values can become very large.
- Promotion-XP growth after level 9 uses the previous chosen pattern: the percentage growth rate becomes 20% smaller each level. These are promotion requirements, separate from kill rewards.
- All 101 kill-XP lists are extended at startup to 99 entries: `XP1*(2*level-1)`. The original nine rewards are unchanged. Native sharing, recipient bonuses and stored-XP caps remain; excess XP can still be discarded when a recipient is full.
- Promotion-button, level-label, sale-value and Experimental Death Knell size issues were fixed. Two-digit rank artwork is assembled from the game's existing number artwork.

## Technologies and abilities

- Offline technology-unlock checks and the four-selection limit are bypassed; all existing available technologies can be selected.
- Hound, Vortex, Sledgehammer, Steel Ball, Fire Badger, Stormcaller, Hacker, Scorpion, Vulcan, War Factory and Fortress use standard Mountain AA tech **312002** in place of the added Arclight tech **3115**. It costs 300 supplies and applies a **40% main-weapon damage penalty**. Original Arclight and Mountain definitions are unchanged. Alternate Expedition unit definitions are unchanged.
- Rhino has Sandworm AA tech 3123. Actual air-target engagement still depends on the weapon's reach and behavior.
- Research Center Field Recovery uses reusable skill 900010 across the requested offline scope.
- Configured `disableTechnology` effects are disabled; other effects of EMP abilities remain.
- Nine explicit friendly-fire flags are disabled on the selected non-fire effects. Fire terrain is retained. This is not a blanket rewrite of terrain ownership or every damage mechanic.

## Reinforcement pool exclusions

The user-edited item catalog is preserved in `data/reinforcement-items.csv`. It does not list all unit-drop packages and does not encode every native guarantee or later custom card.

Requested exclusions include the mass-produced/ordinary core, armor, sight and fire-control items; the named mass-produced units; Mobilize Battleship, Deployment Module, Shield Airdrop, Missile Strike, Acid Blast, Ion Blast, Lightning Storm and Rhino Assault; plus Explosive Ammo (+5m splash), Portable Shield, Haste Module, Nano Repair Kit, Anti-Interference Module, Photon Coating and Enhancement Module. Duplicate matching entries were disabled where requested. Use the CSV and source history to review the exact records.

## Scope

Automatic offline startup applies to the normal login path. Shared unit definitions, technologies, level caps and kill-XP tables are not confined to solo Survival. Solo-only features are explicitly marked above; co-op did not receive the new solo health or wave-cap settings. Some historical scripts contain earlier values and must not be mistaken for the packaged preset.
