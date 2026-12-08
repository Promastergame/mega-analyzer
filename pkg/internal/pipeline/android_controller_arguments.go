package pipeline

import (
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

type privilegedControllerObject struct {
	class       string
	constructed bool
}

// Resolve the concrete controller in argument zero of the setter's argument
// array (or its direct first parameter). Constructing an unused Stub, logging
// one, or calling setActivityController(null, false) must not establish a hook.
func privilegedControllerArgument(node *bankingMethodNode, target types.Invoke, methods map[string]*bankingMethodNode) string {
	objects := map[string]*privilegedControllerObject{}
	arrays := map[string]map[int]*privilegedControllerObject{}
	integers := map[string]int{}
	var pending map[int]*privilegedControllerObject
	calls := map[int]types.Invoke{}
	for _, call := range node.method.Invokes {
		calls[call.Line] = call
	}
	normalize := func(register string) string { return boundListenerRegister(node.method, register) }
	controllerClass := func(object *privilegedControllerObject) string {
		if object == nil || !object.constructed {
			return ""
		}
		for _, method := range methods {
			if serviceClassDescriptor(method.class.Name) == object.class && serviceClassDescriptor(method.class.SuperClass) == "android/app/IActivityController$Stub" {
				return object.class
			}
		}
		return ""
	}
	for i, raw := range node.method.Body {
		line := node.method.LineStart + i
		if line == target.Line {
			args := append([]string(nil), bankingCallRegisters(target)...)
			for j := range args {
				args[j] = normalize(args[j])
			}
			if target.Method == "setActivityController" && strings.HasPrefix(target.Params, "Landroid/app/IActivityController;") && len(args) > 1 {
				return controllerClass(objects[args[1]])
			}
			argument := 1
			if serviceClassDescriptor(target.Class) == "java/lang/reflect/Method" && target.Method == "invoke" {
				argument = 2
			}
			if len(args) > argument {
				return controllerClass(arrays[args[argument]][0])
			}
			return ""
		}
		if line > target.Line {
			break
		}
		code := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		parts := strings.Fields(strings.ReplaceAll(code, ",", " "))
		if len(parts) == 0 || strings.HasPrefix(code, ".") || strings.HasPrefix(code, ":") {
			continue
		}
		if call, ok := calls[line]; ok {
			pending = nil
			args := bankingCallRegisters(call)
			if call.Method == "<init>" && len(args) > 0 {
				if object := objects[normalize(args[0])]; object != nil && object.class == serviceClassDescriptor(call.Class) {
					object.constructed = true
				}
			}
			continue
		}
		if strings.HasPrefix(parts[0], "if-") || strings.HasPrefix(parts[0], "goto") || strings.Contains(parts[0], "switch") || strings.HasPrefix(parts[0], "return") {
			clear(objects)
			clear(arrays)
			clear(integers)
			pending = nil
			continue
		}
		if strings.HasPrefix(parts[0], "filled-new-array") {
			pending = map[int]*privilegedControllerObject{}
			start, end := strings.IndexByte(code, '{'), strings.IndexByte(code, '}')
			if start >= 0 && end > start {
				registers := expandRegisterRange(code[start+1 : end])
				if len(registers) > 0 {
					pending[0] = objects[normalize(registers[0])]
				}
			}
			continue
		}
		if parts[0] == "aput-object" && len(parts) >= 4 {
			array := arrays[normalize(parts[2])]
			if array != nil {
				if index, known := integers[normalize(parts[3])]; known {
					array[index] = objects[normalize(parts[1])]
				} else {
					delete(array, 0)
				}
			}
			continue
		}
		if strings.HasPrefix(parts[0], "check-cast") {
			continue
		}
		destination := parseDestRegister(code)
		if destination == "" {
			pending = nil
			continue
		}
		destination = normalize(destination)
		object, array, integer, known := (*privilegedControllerObject)(nil), map[int]*privilegedControllerObject(nil), 0, false
		switch {
		case parts[0] == "new-instance" && len(parts) >= 3:
			object = &privilegedControllerObject{class: serviceClassDescriptor(parts[2])}
		case parts[0] == "new-array":
			array = map[int]*privilegedControllerObject{}
		case parts[0] == "move-result-object":
			array = pending
		case strings.HasPrefix(parts[0], "move-object") && len(parts) >= 3:
			object, array = objects[normalize(parts[2])], arrays[normalize(parts[2])]
		case strings.HasPrefix(parts[0], "const") && len(parts) >= 3:
			value, err := strconv.ParseInt(parts[2], 0, 32)
			integer, known = int(value), err == nil
		case strings.HasPrefix(parts[0], "move") && len(parts) >= 3:
			integer, known = integers[normalize(parts[2])]
		}
		delete(objects, destination)
		delete(arrays, destination)
		delete(integers, destination)
		if object != nil {
			objects[destination] = object
		}
		if array != nil {
			arrays[destination] = array
		}
		if known {
			integers[destination] = integer
		}
		pending = nil
	}
	return ""
}
