import type {
  AttackListResponse,
  AttackReplayRequest,
  AttackReplayResponse,
  DecisionPage,
  ProtocolListResponse,
  ResultsSummary,
  RunConfig,
  TokenInspection,
} from "@/api/client";

export type ProtocolInfo = ProtocolListResponse["protocols"][number];
export type AttackInfo = AttackListResponse["attacks"][number];
export type AttackClassId = AttackInfo["class_id"];
export type Capability = AttackInfo["required_defense_cap"];
export type DecisionRecord = DecisionPage["items"][number];
export type ResultsAdaptiveCurve = NonNullable<ResultsSummary["adaptive"]>[number];
export type AdaptiveCurvePoint = NonNullable<ResultsAdaptiveCurve["points"]>[number];
export type AdaptiveStrategyBreakdown = NonNullable<
  AdaptiveCurvePoint["strategy_breakdown"]
>[number];
export type RateEstimate = AdaptiveCurvePoint["success"];
export type AttackAttempt = AttackReplayRequest["attempt"];
export type AttackReplayResult = AttackReplayResponse;
export type AttackRunConfig = RunConfig;

export type OracleLabel = DecisionRecord["oracle_label"];
export type DecisionValue = DecisionRecord["decision"];
export type OutcomeCode = AttackReplayResponse["outcome"];

export type TokenInspectionResult = TokenInspection;
export type TokenLink = NonNullable<TokenInspection["links"]>[number];
export type ScopeDiff = NonNullable<TokenLink["scope_diff_from_parent"]>;
export type Scope = NonNullable<TokenLink["scope"]>;
export type ScopeAction = Scope["actions"][number];
export type CaveatChange = NonNullable<ScopeDiff["caveat_changes"]>[number];
