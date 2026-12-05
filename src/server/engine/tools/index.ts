/**
 * Engine-facing surface of the single Option 7 tool registry (`registry.ts`). Provider schema consts are imported
 * from `registry.ts` directly by `live-turn-driver.ts` (the seam guard statically resolves `OPTION7_PI_TOOLS`).
 */
export {
  bumpToolCount,
  initialToolCounts,
  investigatorToolNames,
  malformedToolArgsSummary,
  parseToolSummary,
  toolNamesFor,
  toolOutcomeOf,
  toolPromptRules,
  VERDICT_TOOLS,
  type InvestigatorAction,
  type Option7ToolMixCounts,
} from './registry.ts'
