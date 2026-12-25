package apkloader

import "context"

// EvaluateOwnedStaticPrefix collects proven transformed string values on the
// concrete normal execution prefix of a static method. It stops at the first
// unknown effect or value; a prefix result does not establish a method return.
func EvaluateOwnedStaticPrefix(ctx context.Context, method OwnedDEXMethod, resolver *OwnedMethodResolver, statics *OwnedStaticResolver, arguments []OwnedStaticValue, config DalvikEmulatorConfig) DalvikEmulationResult {
	config = normalizeDalvikEmulatorConfig(config)
	if !method.IsStatic() || len(arguments) != len(method.Parameters) {
		return DalvikEmulationResult{Status: DalvikEmulationAbstained, StopReason: "static prefix method or argument mismatch"}
	}
	var args []emuValue
	argumentBytes := 0
	for i, argument := range arguments {
		parameter := method.Parameters[i]
		argument.TypeName = parameter
		cost, valid := boundedStaticArgument(argument, config, 0)
		argumentBytes += cost
		if !valid || argumentBytes > config.MaxAllocatedBytes {
			return DalvikEmulationResult{Status: DalvikEmulationBudgetExhausted, StopReason: "constant argument budget exceeded"}
		}
		if !compatibleStaticArgument(argument, parameter) {
			return DalvikEmulationResult{Status: DalvikEmulationAbstained, StopReason: "constant argument type mismatch"}
		}
		value, ok := emuValueFromOwnedStatic(argument)
		if !ok {
			return DalvikEmulationResult{Status: DalvikEmulationAbstained, StopReason: "non-concrete argument"}
		}
		args = append(args, value)
		if parameter == "J" {
			high := value
			high.wideHigh = true
			args = append(args, high)
		}
	}
	result, _, _ := evaluateOwnedMethodMode(ctx, method, resolver, statics, args, config, true, argumentBytes, true)
	return result
}
