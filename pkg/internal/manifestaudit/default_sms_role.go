package manifestaudit

import (
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
)

// DefaultSMSRole records the complete declared manifest contract for an Android
// default SMS handler. Disabled components are retained as a latent capability;
// they do not establish current eligibility or a user grant of ROLE_SMS.
type DefaultSMSRole struct {
	SendToActivities   []string
	SMSReceivers       []string
	WAPReceivers       []string
	RespondServices    []string
	GeneratedNames     []string
	DisabledComponents []string
	EnabledContract    bool
}

// DetectDefaultSMSAppRole requires all four kinds of exported role
// components. SENDTO schemes must occur in SENDTO filters on the same activity;
// unrelated filters and separate incomplete activities cannot complete it. A
// declared disabled component can be enabled by its owning app, so it belongs
// in this inventory with an explicit state, rather than disappearing entirely.
func DetectDefaultSMSAppRole(m *axml.Manifest) *DefaultSMSRole {
	if m == nil {
		return nil
	}
	role := &DefaultSMSRole{}
	disabled := map[string]struct{}{}
	available := func(c axml.Component, kind ComponentKind) bool {
		if c.Enabled != nil && !*c.Enabled {
			disabled[c.Name] = struct{}{}
		}
		return c.Name != "" && effectiveExported(c, kind, EffectiveTargetSDK(m))
	}
	for _, c := range m.Activities {
		if !available(c, KindActivity) {
			continue
		}
		schemes := map[string]bool{}
		for _, f := range c.IntentFilts {
			if !smsFilterAction(f, "android.intent.action.SENDTO") {
				continue
			}
			for _, scheme := range f.DataScheme {
				schemes[scheme] = true
			}
		}
		if schemes["sms"] && schemes["smsto"] && schemes["mms"] && schemes["mmsto"] {
			role.SendToActivities = append(role.SendToActivities, c.Name)
		}
	}
	for _, c := range m.Receivers {
		if !available(c, KindReceiver) {
			continue
		}
		for _, f := range c.IntentFilts {
			if c.Permission == "android.permission.BROADCAST_SMS" && smsFilterAction(f, "android.provider.Telephony.SMS_DELIVER") {
				role.SMSReceivers = append(role.SMSReceivers, c.Name)
			}
			if c.Permission == "android.permission.BROADCAST_WAP_PUSH" && smsFilterAction(f, "android.provider.Telephony.WAP_PUSH_DELIVER") {
				role.WAPReceivers = append(role.WAPReceivers, c.Name)
			}
		}
	}
	for _, c := range m.Services {
		if !available(c, KindService) || c.Permission != "android.permission.SEND_RESPOND_VIA_MESSAGE" {
			continue
		}
		for _, f := range c.IntentFilts {
			if smsFilterAction(f, "android.intent.action.RESPOND_VIA_MESSAGE") {
				role.RespondServices = append(role.RespondServices, c.Name)
			}
		}
	}
	if len(role.SendToActivities) == 0 || len(role.SMSReceivers) == 0 || len(role.WAPReceivers) == 0 || len(role.RespondServices) == 0 {
		return nil
	}
	generated := map[string]struct{}{}
	contractDisabled := map[string]struct{}{}
	role.EnabledContract = true
	for _, list := range []*[]string{&role.SendToActivities, &role.SMSReceivers, &role.WAPReceivers, &role.RespondServices} {
		seen := map[string]struct{}{}
		for _, name := range *list {
			seen[name] = struct{}{}
		}
		*list = sortedKeys(seen)
		hasEnabled := false
		for _, name := range *list {
			if _, off := disabled[name]; off {
				contractDisabled[name] = struct{}{}
			} else {
				hasEnabled = true
			}
			if generatedSMSComponentName(name) {
				generated[name] = struct{}{}
			}
		}
		role.EnabledContract = role.EnabledContract && hasEnabled
	}
	role.GeneratedNames = sortedKeys(generated)
	role.DisabledComponents = sortedKeys(contractDisabled)
	return role
}

func smsFilterAction(f axml.IntentFilter, want string) bool {
	for _, action := range f.Actions {
		if action == want {
			return true
		}
	}
	return false
}

// This narrow shape is evidence of generated names, not proof of obfuscation
// or malicious behavior. Normal short R8 names are deliberately not inferred.
func generatedSMSComponentName(name string) bool {
	base, suffix, ok := strings.Cut(name[strings.LastIndex(name, ".")+1:], "_")
	if !ok || len(suffix) < 4 || len(suffix) > 16 || !(strings.HasSuffix(base, "Activity") || strings.HasSuffix(base, "Receiver") || strings.HasSuffix(base, "Service")) {
		return false
	}
	for _, c := range suffix {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func (role *DefaultSMSRole) issue() Issue {
	title := "Complete default SMS app role contract"
	description := "The manifest declares the complete default SMS app contract: a SENDTO activity for sms, smsto, mms and mmsto; an SMS_DELIVER receiver guarded by BROADCAST_SMS; a WAP_PUSH_DELIVER receiver guarded by BROADCAST_WAP_PUSH; and a RESPOND_VIA_MESSAGE service guarded by SEND_RESPOND_VIA_MESSAGE."
	if role.EnabledContract {
		description += " The manifest components support role eligibility; this is not evidence that ROLE_SMS was granted or messages were intercepted."
	} else {
		title = "Complete default SMS app role declarations with disabled components"
		description += " Required components are disabled in the manifest, so current role eligibility is not established. This records a latent declared capability: the owning app would need to enable the disabled handlers before they could participate in the role. No runtime enablement, ROLE_SMS grant or SMS interception is established."
	}
	payload := fmt.Sprintf("SENDTO (sms, smsto, mms, mmsto): %s\nSMS_DELIVER / BROADCAST_SMS: %s\nWAP_PUSH_DELIVER / BROADCAST_WAP_PUSH: %s\nRESPOND_VIA_MESSAGE / SEND_RESPOND_VIA_MESSAGE: %s", strings.Join(role.SendToActivities, ", "), strings.Join(role.SMSReceivers, ", "), strings.Join(role.WAPReceivers, ", "), strings.Join(role.RespondServices, ", "))
	if len(role.DisabledComponents) > 0 {
		description += " Disabled component(s): " + strings.Join(role.DisabledComponents, ", ") + "."
		payload += "\nDeclared android:enabled=false: " + strings.Join(role.DisabledComponents, ", ")
	}
	if len(role.GeneratedNames) > 0 {
		description += " Generated component name(s): " + strings.Join(role.GeneratedNames, ", ") + ". Review these handlers and the app's messaging purpose; names alone do not establish abuse."
	}
	return Issue{ID: "manifest.default_sms_app_role", Title: title, Description: description,
		Severity: SevInfo, Score: 0, Component: role.SendToActivities[0], ComponentKind: KindActivity,
		Reference: "Android Telephony: default SMS application requirements",
		Payload:   payload}
}
