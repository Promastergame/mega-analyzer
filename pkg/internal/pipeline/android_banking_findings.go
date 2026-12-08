package pipeline

import (
	"encoding/xml"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

var firebaseDatabaseEndpoint = regexp.MustCompile(`(?i)https?://[a-z0-9][a-z0-9.-]*\.(?:firebaseio\.com|firebasedatabase\.app)(?:/[^\s<>"']*)?`)
var publicIPLookupEndpoint = regexp.MustCompile(`(?i)https?://api(?:6|64)?\.ipify\.org(?:[/?][^\s<>"']*)?`)

type bankingWitness struct {
	location finding.Location
	value    string
}

type bankingCodeSignals struct {
	publicIP                                                                                                                                     []bankingWitness
	sms, smsRead, smsSend, smsExplicitUpload, contactsRead, notifications, otpSuppression, identifiers, profile, firebaseWrite, firebaseCommands []bankingWitness
	cancel, policy, alarm, startService, bridges, webLoad                                                                                        []bankingWitness
	credentialCapture, credentialOverlays, htmlInjection                                                                                         []bankingWitness
	endpoints                                                                                                                                    []bankingWitness
}

// androidBankingBehaviorFindings correlates app call sites, rather than SDK
// implementations. A Firebase configuration, an old target or an absent
// launcher alone is never a malware verdict.
func androidBankingBehaviorFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil {
		return nil
	}
	signals := collectBankingCodeSignals(result)
	manifest := retainedAPKManifest(result)
	out := paymentPINSubmissionFindings(result)
	out = append(out, nativePaymentSecretSubmissionFindings(result)...)
	add := func(rule, title, desc, severity string, kind finding.Kind, witnesses ...[]bankingWitness) {
		if item := bankingCorrelatedFinding(rule, title, desc, severity, kind, witnesses...); item != nil {
			out = append(out, *item)
		}
	}
	if len(signals.otpSuppression) > 0 {
		add("android.otp.notification_content_suppression", "OTP notification content read and hidden", "A notification-listener method checks an OTP-related marker, reads notification text or the notification object, and invokes notification cancellation. This is a strong OTP suppression capability; static evidence does not prove special access was granted, a particular bank was targeted or a notification was actually hidden.", "high", finding.KindMalware, signals.otpSuppression)
	}
	if len(signals.credentialCapture) > 0 {
		add("android.credential.device_lock_capture_upload", "Device lock-screen credential capture and server upload code", "App code contains a device PIN/pattern capture routine explicitly named as saving the captured credential or cipher to a server. This is strong credential-theft evidence; static analysis does not establish runtime reachability or successful collection/transmission.", "high", finding.KindMalware, signals.credentialCapture)
	}
	if len(signals.credentialOverlays) > 0 && len(signals.htmlInjection) > 0 && len(signals.webLoad) > 0 {
		add("android.phishing.targeted_password_overlay_injection", "Targeted password overlays with dynamic WebView injection", "App code contains password overlays named for sensitive third-party services, an HTML injection/configuration marker and a WebView content-loading call. This combination is consistent with targeted credential phishing; specific target delivery, entered-value capture and transmission remain unverified.", "high", finding.KindMalware, signals.credentialOverlays, signals.htmlInjection, signals.webLoad)
	}
	if len(signals.smsRead) > 0 {
		severity, kind := "info", finding.KindInventory
		if len(signals.smsExplicitUpload) > 0 {
			// A named syncSmsToServer/uploadSmsTo routine that also invokes a
			// network API, combined with SMS-provider reads in app code, is a
			// high-risk collection-and-sync capability. The finding still does
			// not claim that the queried rows reach the network sink; the source
			// to sink relationship must be confirmed from its evidence locations.
			severity, kind = "high", finding.KindMalware
		}
		add("android.sms.content_collection", "SMS/MMS content collection and synchronization capability", "App code queries the SMS or MMS content provider. A bounded app call path from an SMS synchronization routine to a network write raises this to a high-risk collection-and-sync capability; delegated provider reads and network writes are included when resolved. Static call reachability does not prove that queried rows reach a request argument, successful transmission or malicious use.", severity, kind, signals.smsRead, signals.smsSend, signals.smsExplicitUpload)
	}
	if len(signals.contactsRead) > 0 {
		add("android.contacts.content_collection", "Contacts provider access", "An app method queries the system contacts provider. This establishes a contact-read capability, not that contact data is persisted, transmitted or used for targeting.", "info", finding.KindInventory, signals.contactsRead)
	}
	// The form parser records a source fact independently of scored matches.
	// Filtering a low-signal inventory match must not make that inspected asset
	// disappear from the report or manufacture a malware classification.
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.IsLibrary || file.AndroidPaymentForm == nil {
			continue
		}
		alreadyProjected := false
		for _, match := range file.Matches {
			alreadyProjected = alreadyProjected || match.Metadata["rule_id"] == "android.asset.payment_form_native_bridge"
		}
		if !alreadyProjected {
			form := file.AndroidPaymentForm
			add("android.asset.payment_form_native_bridge", "Payment credential form with native JavaScript bridge", "The bundled HTML has payment-sensitive input attributes and a native JavaScript call expression. This is a form/bridge inventory observation; asset loading, input-to-call data flow and phishing intent remain unverified.", "info", finding.KindInventory, []bankingWitness{{form.Location, form.Snippet}})
		}
	}

	var manifestEvidence []bankingWitness
	permissions := map[string]bool{}
	hidden, boot, listener := false, false, false
	masquerade := false
	if manifest != nil {
		for _, perm := range manifest.Permissions {
			permissions[perm] = true
		}
		manifestEvidence = []bankingWitness{{finding.Location{File: "AndroidManifest.xml", Line: 1}, "package=" + manifest.Package}}
		hidden = !bankingManifestHasLauncher(manifest)
		for _, receiver := range manifest.Receivers {
			if receiver.Enabled != nil && !*receiver.Enabled {
				continue
			}
			for _, filter := range receiver.IntentFilts {
				if slices.Contains(filter.Actions, "android.intent.action.BOOT_COMPLETED") || slices.Contains(filter.Actions, "android.intent.action.LOCKED_BOOT_COMPLETED") {
					boot = true
					manifestEvidence = append(manifestEvidence, bankingWitness{finding.Location{File: "AndroidManifest.xml"}, "Boot receiver: " + receiver.Name})
				}
			}
		}
		for _, service := range manifest.Services {
			if service.Enabled != nil && !*service.Enabled {
				continue
			}
			if service.Permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" {
				listener = true
				manifestEvidence = append(manifestEvidence, bankingWitness{finding.Location{File: "AndroidManifest.xml"}, "Notification listener: " + service.Name})
			}
		}
		masqueradeEvidence := knownPackageImpersonationEvidence(result, manifest)
		masqueradeEvidence = append(masqueradeEvidence, governmentPaymentImpersonationEvidence(result, manifest, signals)...)
		masquerade = len(masqueradeEvidence) > 0
		if masquerade {
			add("android.masquerading.known_package_brand_mismatch", "Service branding conflicts with application identity (T1655.001)",
				"App identity conflicts with a recognized service: either a known application ID has an unrelated brand and foreign components, or an unofficial package uses government-service branding and its official portal alongside card/UPI PIN screens and message collection. This combination warrants impersonation and payment-phishing review; signature, authorization and ownership are unverified.", "high", finding.KindMalware, masqueradeEvidence)
		}
		if hidden && (masquerade || (boot && len(signals.sms) > 0 && (len(signals.firebaseWrite) > 0 || len(signals.smsExplicitUpload) > 0))) {
			add("android.evasion.hidden_launcher_sensitive_background", "No launcher entry with sensitive background capabilities (T1628.001)",
				"The manifest has no MAIN/LAUNCHER entry while identity mismatch or boot-triggered SMS collection and database writes are present. The absent icon can conceal this app from normal launcher access. Service-only and companion applications can also omit launcher entries; dynamic icon removal is not established.", "medium", finding.KindMalware, manifestEvidence, signals.sms)
		}
		var aggressive []string
		for _, perm := range []string{"SEND_SMS_NO_CONFIRMATION", "WRITE_SMS", "BROADCAST_SMS", "PROCESS_OUTGOING_CALLS"} {
			if permissions["android.permission."+perm] {
				aggressive = append(aggressive, perm)
			}
		}
		if len(aggressive) > 0 {
			witness := []bankingWitness{{finding.Location{File: "AndroidManifest.xml"}, strings.Join(aggressive, ", ")}}
			add("android.telephony.aggressive_permission_declarations", "Privileged SMS and outgoing-call permission requests", "The manifest requests "+strings.Join(aggressive, ", ")+". Signature, privileged-app, default-SMS-role and Android-version restrictions can prevent these requests from being granted; declarations do not prove interception or silent sending.", "info", finding.KindInventory, witness)
		}
		if listener && (permissions["android.permission.ACCESS_NOTIFICATION_POLICY"] || permissions["android.permission.ACCESS_NOTIFICATIONS"]) {
			severity, kind := "info", finding.KindInventory
			if len(signals.cancel)+len(signals.policy) > 0 && len(signals.sms) > 0 {
				severity, kind = "medium", finding.KindMalware
			}
			add("android.notifications.suppression_capability", "Notification listener and notification suppression capability", "A notification-listener service co-occurs with notification-policy/access permission requests. Cancellation or interruption-filter call sites are listed when present. These capabilities can hide OTP or bank alerts, but permission requests alone do not prove notification suppression and special access requires user/platform approval.", severity, kind, manifestEvidence, signals.cancel, signals.policy)
		}
		if boot && len(signals.alarm) > 0 && len(signals.startService) > 0 {
			severity, kind := "info", finding.KindInventory
			if hidden && (len(signals.sms) > 0 || masquerade) {
				severity, kind = "medium", finding.KindMalware
			}
			desc := "Boot receiver declarations co-occur with app AlarmManager scheduling and service-start call sites. These provide restart/persistence capabilities; the actual boot-to-alarm-to-service call path and OS scheduling are unverified."
			if permissions["android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"] {
				desc += " REQUEST_IGNORE_BATTERY_OPTIMIZATIONS is requested; exemption approval is unverified."
			}
			add("android.persistence.boot_alarm_service", "Boot, alarm and background-service persistence capabilities", desc, severity, kind, manifestEvidence, signals.alarm, signals.startService)
		}
		modern := []string{}
		for _, perm := range []string{"POST_NOTIFICATIONS", "START_FOREGROUND_SERVICES_FROM_BACKGROUND", "BLUETOOTH_SCAN", "SCHEDULE_EXACT_ALARM"} {
			if permissions["android.permission."+perm] {
				modern = append(modern, perm)
			}
		}
		if manifest.TargetSDK > 0 && manifest.TargetSDK <= 28 && len(modern) > 0 {
			severity, kind := "info", finding.KindInventory
			if masquerade || (hidden && boot && len(signals.sms) > 0) {
				severity, kind = "medium", finding.KindMalware
			}
			add("android.evasion.legacy_target_modern_permissions", "Legacy target SDK with modern permission requests", fmt.Sprintf("targetSdkVersion=%d co-occurs with Android 12/13-era requests (%s). Older targets can retain compatibility behavior; these declarations alone do not prove intentional SDK downgrade or bypass modern OS restrictions.", manifest.TargetSDK, strings.Join(modern, ", ")), severity, kind, manifestEvidence)
		}
	}
	sensitive := len(signals.sms)+len(signals.notifications)+len(signals.identifiers) > 0
	appendFirebaseBankingFindings(add, signals, manifestEvidence, masquerade, hidden, boot)
	if len(signals.identifiers) > 0 && len(signals.profile) >= 3 {
		severity, kind := "info", finding.KindInventory
		if len(signals.firebaseWrite) > 0 && (masquerade || hidden && boot && len(signals.sms) > 0) {
			severity, kind = "high", finding.KindMalware
		}
		add("android.collection.device_sim_profile", "Device and SIM profiling with structured device fields", "App code collects device/SIM identifiers and constructs a structured profile containing multiple device attributes. Database-write call sites and public-IP lookup URLs are included when present; the collected values reaching a remote sink is unverified.", severity, kind, signals.identifiers, signals.profile, signals.firebaseWrite, signals.publicIP)
	}
	if bridgeSinks := bankingBridgeNativeWitnesses(result); len(bridgeSinks) > 0 {
		severity, kind := "info", finding.KindInventory
		if masquerade || hidden && boot && len(signals.sms) > 0 {
			severity, kind = "high", finding.KindMalware
		}
		add("android.webview.bridge_delegated_native_capability", "JavaScript interface reaches native capability through app helpers", "An annotated JavaScript interface method has a bounded exact-call path through app helper methods to the listed SMS, telephony, notification, database or execution API. This preserves delegated capabilities such as triggerEvent handlers. Interface registration, argument-level data flow, JavaScript caller trust and runtime execution remain unverified.", severity, kind, bridgeSinks)
	}
	if len(signals.bridges) > 0 && len(signals.webLoad) > 0 && sensitive {
		var forms []bankingWitness
		owners := recoveredManifestOwners(result)
		for _, path := range sortedFilePaths(result) {
			if file := result.Files[path]; file != nil && !file.IsLibrary && bankingOuterFile(result, path, file, owners) {
				if form := file.AndroidPaymentForm; form != nil {
					forms = append(forms, bankingWitness{form.Location, form.Snippet})
					continue
				}
				for _, match := range file.Matches {
					if match.Metadata["rule_id"] == "android.asset.payment_form_native_bridge" {
						forms = append(forms, bankingWitness{finding.Location{File: path, Line: match.Line}, match.Pattern})
					}
				}
			}
		}
		if len(forms) > 0 {
			severity, kind := "info", finding.KindInventory
			if masquerade || hidden && boot && len(signals.sms) > 0 {
				severity, kind = "high", finding.KindMalware
			}
			add("android.phishing.payment_webview_sensitive_collection", "Payment credential HTML, native bridge and sensitive collection", "A bundled HTML form requests payment credentials and calls a native JavaScript bridge. App WebView loading/bridge call sites co-occur with SMS, notification or device collection. Review for credential phishing; this correlation does not prove the asset is loaded, that entered values reach the bridge, or that a remote party receives them. Legitimate payment and anti-fraud UIs can share these APIs.", severity, kind, forms, signals.bridges, signals.webLoad, signals.sms, signals.notifications)
		}
	}
	return append(out, recoveredFirebaseBankingFindings(result)...)
}

func collectBankingCodeSignals(result *types.AnalysisResult, scopes ...string) bankingCodeSignals {
	var s bankingCodeSignals
	seenEndpoint := map[string]bool{}
	owners := recoveredManifestOwners(result)
	scope := "outer"
	if len(scopes) > 0 {
		scope = scopes[0]
	}
	if scope == "outer" {
		s.smsExplicitUpload = explicitSMSUploadNetworkWitnesses(result, owners)
	}
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.IsLibrary || manifestReachabilityScope(canonicalArtifactPath(result.TargetDir, path), file, owners) != scope {
			continue
		}
		endpoint := func(value string, loc finding.Location) {
			for _, url := range firebaseDatabaseEndpoint.FindAllString(value, -1) {
				if !seenEndpoint[url] {
					seenEndpoint[url] = true
					s.endpoints = append(s.endpoints, bankingWitness{loc, url})
				}
			}
			for _, url := range publicIPLookupEndpoint.FindAllString(value, -1) {
				if !seenEndpoint[url] {
					seenEndpoint[url] = true
					s.publicIP = append(s.publicIP, bankingWitness{loc, "Public-IP lookup reference: " + url})
				}
			}
		}
		for _, match := range file.Matches {
			endpoint(match.Pattern+" "+match.Text, finding.Location{File: path, Line: match.Line})
		}
		for _, reference := range file.NetworkReferences {
			endpoint(reference.URL, finding.Location{File: path, Line: reference.Line})
		}
		for _, value := range file.RecoveredStrings {
			endpoint(value, finding.Location{File: path})
		}
		class := file.SmaliClass
		if class == nil || !file.IsAppCode || class.IsLibrary {
			continue
		}
		var classOTPWitnesses []bankingWitness
		for _, candidate := range class.Methods {
			for _, literal := range candidate.StringConsts {
				value := strings.ToLower(strings.TrimSpace(literal.Value))
				if strings.Contains(value, "otp") || strings.Contains(value, "one-time password") || strings.Contains(value, "verification code") {
					classOTPWitnesses = append(classOTPWitnesses, bankingWitness{
						finding.Location{File: path, Line: literal.Line, Class: class.Name, Method: candidate.Name},
						"OTP-related notification marker: " + literal.Value,
					})
				}
			}
		}
		for _, method := range class.Methods {
			loc := finding.Location{File: path, Line: method.LineStart, Class: class.Name, Method: method.Name}
			profile := map[string]bool{}
			mapPut := false
			methodHasSMSURI, methodHasContactsURI, methodHasOTP, methodHasNotificationText, methodHasNotificationObject := false, false, false, false, false
			var smsURIWitnesses, contactsURIWitnesses, otpContentWitnesses []bankingWitness
			for _, literal := range method.StringConsts {
				value := strings.ToLower(strings.TrimSpace(literal.Value))
				if strings.HasPrefix(value, "content://sms") || strings.HasPrefix(value, "content://mms") {
					methodHasSMSURI = true
					l := loc
					l.Line = literal.Line
					smsURIWitnesses = append(smsURIWitnesses, bankingWitness{l, literal.Value})
				}
				if strings.HasPrefix(value, "content://com.android.contacts") || strings.HasPrefix(value, "content://contacts") {
					methodHasContactsURI = true
					l := loc
					l.Line = literal.Line
					contactsURIWitnesses = append(contactsURIWitnesses, bankingWitness{l, literal.Value})
				}
				if strings.Contains(value, "otp") || strings.Contains(value, "one-time password") || strings.Contains(value, "verification code") {
					methodHasOTP = true
					l := loc
					l.Line = literal.Line
					otpContentWitnesses = append(otpContentWitnesses, bankingWitness{l, "OTP-related notification marker: " + literal.Value})
				}
				if value == "android.title" || value == "android.text" || value == "android.bigtext" || value == "android.big_text" {
					methodHasNotificationText = true
					l := loc
					l.Line = literal.Line
					otpContentWitnesses = append(otpContentWitnesses, bankingWitness{l, "Notification content field: " + literal.Value})
				}
				if strings.EqualFold(strings.TrimSpace(literal.Value), "LOCAL_SERVICE_INJECTION_TARGET") {
					l := loc
					l.Line = literal.Line
					s.htmlInjection = append(s.htmlInjection, bankingWitness{l, literal.Value})
				}
			}
			classIdentity := strings.ToLower(class.Name + " " + method.Name)
			for _, field := range method.FieldAccesses {
				c := serviceClassDescriptor(field.Class)
				if field.IsRead && field.Field == "CONTENT_URI" && (c == "android/provider/Telephony$Sms" || c == "android/provider/Telephony$Mms" || c == "android/provider/Telephony$MmsSms") {
					methodHasSMSURI = true
					l := loc
					l.Line = field.Line
					smsURIWitnesses = append(smsURIWitnesses, bankingWitness{l, field.Class + "->CONTENT_URI:Landroid/net/Uri;"})
				}
			}
			isNotificationListener := serviceClassDescriptor(class.SuperClass) == "android/service/notification/NotificationListenerService" || strings.Contains(strings.ToLower(class.Name), "notificationlistener")
			// Kotlin often stores protocol markers in a class initializer while
			// the listener callback reads notification text and cancels the item.
			// Correlate that class constant with the callback's same-method
			// content read and cancellation, rather than requiring a duplicated
			// OTP literal inside onNotificationPosted.
			if isNotificationListener && !methodHasOTP && len(classOTPWitnesses) > 0 {
				methodHasOTP = true
				otpContentWitnesses = append(otpContentWitnesses, classOTPWitnesses...)
			}
			if strings.Contains(classIdentity, "alipaypasswordoverlay") || strings.Contains(classIdentity, "wechatpasswordoverlay") || strings.Contains(classIdentity, "googleplayverifyoverlay") {
				s.credentialOverlays = append(s.credentialOverlays, bankingWitness{loc, "Targeted credential-overlay class: " + class.Name})
			}
			if strings.Contains(classIdentity, "injectionconfigmanager") || strings.Contains(classIdentity, "local_service_injection_target") {
				s.htmlInjection = append(s.htmlInjection, bankingWitness{loc, "Dynamic HTML-injection configuration marker: " + class.Name + "->" + method.Name})
			}
			if strings.Contains(classIdentity, "local_service_injection_target") {
				s.htmlInjection = append(s.htmlInjection, bankingWitness{loc, "LOCAL_SERVICE_INJECTION_TARGET"})
			}
			if bankingLockCredentialMarker(class.Name, method.Name) {
				s.credentialCapture = append(s.credentialCapture, bankingWitness{loc, "Device lock credential upload routine: " + class.Name + "->" + method.Name})
			}
			for _, literal := range method.StringConsts {
				l := loc
				l.Line = literal.Line
				endpoint(literal.Value, l)
				for _, key := range []string{"android_id", "deviceID", "modelName", "androidV", "isRooted", "batteryPercentage", "cpuArchitecture", "isSDCardAvailable"} {
					if strings.EqualFold(literal.Value, key) {
						profile[key] = true
					}
				}
			}
			for _, call := range method.Invokes {
				c := serviceClassDescriptor(call.Class)
				w := bankingWitness{loc, call.FullSignature()}
				w.location.Line = call.Line
				if c == "android/telephony/SmsMessage" && (call.Method == "getMessageBody" || call.Method == "getDisplayMessageBody") || c == "android/provider/Telephony$Sms$Intents" && call.Method == "getMessagesFromIntent" {
					s.sms = append(s.sms, w)
				}
				if c == "android/content/ContentResolver" && call.Method == "query" && methodHasSMSURI {
					s.sms = append(s.sms, w)
					s.smsRead = append(s.smsRead, smsURIWitnesses...)
					if !slices.ContainsFunc(s.smsRead, func(existing bankingWitness) bool { return existing.location == w.location }) {
						s.smsRead = append(s.smsRead, w)
					}
				}
				if c == "android/content/ContentResolver" && call.Method == "query" && methodHasContactsURI {
					s.contactsRead = append(s.contactsRead, contactsURIWitnesses...)
					s.contactsRead = append(s.contactsRead, w)
				}
				if c == "android/telephony/SmsManager" && (call.Method == "sendTextMessage" || call.Method == "sendMultipartTextMessage") {
					s.smsSend = append(s.smsSend, w)
				}
				if c == "android/service/notification/StatusBarNotification" && call.Method == "getNotification" {
					s.notifications = append(s.notifications, w)
					methodHasNotificationObject = true
				}
				if (c == "android/telephony/TelephonyManager" || c == "android/telephony/SubscriptionInfo") && slices.Contains([]string{"getLine1Number", "getDeviceId", "getImei", "getSubscriberId", "getSimSerialNumber", "getSimOperatorName", "getCarrierName", "getNumber"}, call.Method) || c == "android/provider/Settings$Secure" && call.Method == "getString" && profile["android_id"] {
					s.identifiers = append(s.identifiers, w)
				}
				if c == "com/google/firebase/database/DatabaseReference" {
					if call.Method == "setValue" || call.Method == "updateChildren" || call.Method == "push" {
						// push() only creates a reference and is not a write by itself.
						if call.Method != "push" {
							s.firebaseWrite = append(s.firebaseWrite, w)
						}
					}
				}
				if (c == "com/google/firebase/database/DatabaseReference" || c == "com/google/firebase/database/Query") && (call.Method == "addValueEventListener" || call.Method == "addChildEventListener") {
					s.firebaseCommands = append(s.firebaseCommands, w)
				}
				if call.Method == "put" && (c == "java/util/Map" || c == "java/util/HashMap" || c == "java/util/LinkedHashMap") {
					mapPut = true
				}
				if call.Method == "cancelNotification" || call.Method == "cancelAllNotifications" {
					if c == "android/service/notification/NotificationListenerService" || strings.Contains(c, "NotificationListener") || isNotificationListener {
						s.cancel = append(s.cancel, w)
						if methodHasOTP && (methodHasNotificationText || methodHasNotificationObject) {
							s.otpSuppression = append(s.otpSuppression, otpContentWitnesses...)
							s.otpSuppression = append(s.otpSuppression, w)
						}
					}
				}
				if c == "android/app/NotificationManager" && (call.Method == "setInterruptionFilter" || call.Method == "setNotificationPolicy") {
					s.policy = append(s.policy, w)
				}
				if c == "android/app/AlarmManager" && slices.Contains([]string{"set", "setExact", "setRepeating", "setInexactRepeating", "setAndAllowWhileIdle", "setExactAndAllowWhileIdle"}, call.Method) {
					s.alarm = append(s.alarm, w)
				}
				if slices.Contains([]string{"startService", "startForegroundService"}, call.Method) {
					s.startService = append(s.startService, w)
				}
				if c == "android/webkit/WebView" && call.Method == "addJavascriptInterface" {
					s.bridges = append(s.bridges, w)
				}
				if c == "android/webkit/WebView" && (call.Method == "loadUrl" || call.Method == "loadDataWithBaseURL") {
					s.webLoad = append(s.webLoad, w)
				}
			}
			if mapPut && len(profile) >= 3 {
				keys := make([]string, 0, len(profile))
				for key := range profile {
					keys = append(keys, key)
				}
				sort.Strings(keys)
				for _, key := range keys {
					s.profile = append(s.profile, bankingWitness{loc, "Structured device-profile key: " + key})
				}
			}
		}
	}
	return s
}

type bankingMethodNode struct {
	path   string
	class  *types.SmaliClass
	method *types.SmaliMethod
}

// explicitSMSUploadNetworkWitnesses follows a short, exact app-code call chain
// from an explicitly named SMS upload routine to a recognized network API.
// The routine name alone and unconnected server references remain INFO.
func explicitSMSUploadNetworkWitnesses(result *types.AnalysisResult, owners map[string]string) []bankingWitness {
	methods := make(map[string]*bankingMethodNode)
	var roots []*bankingMethodNode
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if !bankingSMSUploadCodeFile(result, path, file, owners) {
			continue
		}
		class := file.SmaliClass
		for i := range class.Methods {
			method := &class.Methods[i]
			node := &bankingMethodNode{path: path, class: class, method: method}
			methods[bankingMethodTargetSignature(class.Name, method)] = node
			if explicitlyNamesSMSUpload(class.Name, method.Name) || namesSMSSynchronization(class.Name, method.Name) {
				roots = append(roots, node)
			}
		}
	}

	for _, root := range roots {
		var delegatedRead []bankingWitness
		if !explicitlyNamesSMSUpload(root.class.Name, root.method.Name) {
			delegatedRead = bankingWalkWitnesses(root, methods, bankingSMSProviderRead)
			if len(delegatedRead) == 0 {
				continue
			}
		}
		network := bankingWalkWitnesses(root, methods, func(_ *bankingMethodNode, call types.Invoke) bool { return bankingNetworkCall(methods, call) })
		if len(network) == 0 {
			continue
		}
		witnesses := []bankingWitness{{finding.Location{File: root.path, Class: root.class.Name, Method: root.method.Name, Line: root.method.LineStart}, "Explicit SMS server-sync routine: " + root.method.FullSignature(root.class.Name)}}
		witnesses = append(witnesses, delegatedRead...)
		witnesses = append(witnesses, network...)
		return witnesses
	}
	return nil
}

// bankingScheduledCoroutineCallback returns the exact invokeSuspend method for
// a nested app class only when this method constructs that instance and then
// passes the same, unwritten receiver register to kotlinx.coroutines.
func bankingScheduledCoroutineCallback(current *bankingMethodNode, call types.Invoke, methods map[string]*bankingMethodNode) (*bankingMethodNode, bool) {
	call.Registers = bankingCallRegisters(call)
	if current == nil || current.method == nil || call.Method != "<init>" || len(call.Registers) == 0 || call.Line <= 0 {
		return nil, false
	}
	classDesc := "L" + serviceClassDescriptor(call.Class) + ";"
	if !strings.Contains(classDesc, "$") {
		return nil, false
	}
	callbackID := classDesc + "->invokeSuspend(Ljava/lang/Object;)Ljava/lang/Object;"
	callback, exists := methods[callbackID]
	if !exists {
		return nil, false
	}
	receiver := call.Registers[0]
	for _, later := range current.method.Invokes {
		if later.Line <= call.Line || !strings.Contains(serviceClassDescriptor(later.Class), "kotlinx/coroutines/") {
			continue
		}
		if !bankingObjectPassedBetween(current.method, receiver, call.Line, later.Line, bankingCallRegisters(later)) {
			continue
		}
		return callback, true
	}
	return nil, false
}

func bankingRegisterWrittenBetween(method *types.SmaliMethod, register string, afterLine, beforeLine int) bool {
	if method == nil || register == "" || len(method.Body) == 0 {
		return true
	}
	for index, raw := range method.Body {
		line := method.LineStart + index
		if line <= afterLine || line >= beforeLine {
			continue
		}
		if parseDestRegister(strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])) == register {
			return true
		}
	}
	return false
}

func bankingSMSUploadCodeFile(result *types.AnalysisResult, path string, file *types.FileAnalysis, owners map[string]string) bool {
	if file == nil || file.SmaliClass == nil {
		return false
	}
	if file.IsAppCode && !file.IsLibrary && !file.SmaliClass.IsLibrary {
		return bankingOuterFile(result, path, file, owners)
	}
	// Embedded DEX often inherits library classification from the enclosing
	// asset path. Admit that code only when its DEX hash is owned by a recovered
	// APK manifest and its class is in that manifest's declared package.
	owner := owners[file.Hash]
	if owner == "" || manifestReachabilityScope(path, file, owners) == "outer" {
		return false
	}
	packageName := bankingEmbeddedManifestPackage(result, owner)
	if packageName == "" {
		return false
	}
	className := serviceClassDescriptor(file.SmaliClass.Name)
	packagePath := strings.ReplaceAll(packageName, ".", "/")
	return className == packagePath || strings.HasPrefix(className, packagePath+"/")
}

func bankingEmbeddedManifestPackage(result *types.AnalysisResult, owner string) string {
	if result == nil || owner == "" {
		return ""
	}
	normalize := func(value string) string {
		value = strings.ReplaceAll(value, "\\", "/")
		return strings.Trim(filepath.ToSlash(filepath.Clean(value)), "/")
	}
	want := normalize(owner)
	for key, file := range result.Files {
		if file == nil || file.XMLData == nil || file.XMLData.ManifestSource == "" || file.XMLData.ManifestSourceTruncated {
			continue
		}
		if normalize(key) != want && normalize(file.Path) != want {
			continue
		}
		var manifest struct {
			Package string `xml:"package,attr"`
		}
		if xml.Unmarshal([]byte(file.XMLData.ManifestSource), &manifest) == nil {
			return strings.TrimSpace(manifest.Package)
		}
	}
	return ""
}

func bankingMethodTargetSignature(className string, method *types.SmaliMethod) string {
	if method == nil {
		return ""
	}
	return bankingInvokeTargetSignature(types.Invoke{Class: className, Method: method.Name, Params: method.Params, ReturnType: method.ReturnType})
}

func explicitlyNamesSMSUpload(className, methodName string) bool {
	identity := strings.ToLower(className + " " + methodName)
	return strings.Contains(identity, "syncsmstoserver") || strings.Contains(identity, "uploadsmsto") || strings.Contains(identity, "forwardsmsto")
}

func bankingInvokeTargetSignature(call types.Invoke) string {
	className := strings.TrimSpace(call.Class)
	if !strings.HasPrefix(className, "L") || !strings.HasSuffix(className, ";") {
		className = "L" + strings.ReplaceAll(strings.Trim(className, "L;"), ".", "/") + ";"
	}
	return className + "->" + call.Method + "(" + call.Params + ")" + call.ReturnType
}

func bankingNetworkSinkInvoke(class, method string) bool {
	if class == "com/google/firebase/database/DatabaseReference" && (method == "setValue" || method == "updateChildren") {
		return true
	}
	if strings.Contains(class, "okhttp") && slices.Contains([]string{"newCall", "execute", "enqueue", "send"}, method) {
		return true
	}
	if strings.Contains(class, "retrofit") && slices.Contains([]string{"enqueue", "execute"}, method) {
		return true
	}
	if strings.Contains(class, "HttpURLConnection") && slices.Contains([]string{"getOutputStream", "connect"}, method) {
		return true
	}
	return class == "java/net/Socket" && method == "getOutputStream"
}

// These correlations use the installed outer manifest. Embedded/recovered
// applications retain their own ownership and must not donate behavior to it.
// Sibling classes*.dex virtual sources still belong to the installed APK.
func bankingOuterFile(result *types.AnalysisResult, path string, file *types.FileAnalysis, owners map[string]string) bool {
	return manifestReachabilityScope(canonicalArtifactPath(result.TargetDir, path), file, owners) == "outer"
}

// Keep a small set of raw app call sites even when no independent detector
// produced a Match. Cross-file correlation must also work without callgraph
// analysis; retaining source evidence does not itself add risk or a finding.
func hasBankingBehaviorSources(file *types.FileAnalysis) bool {
	if file == nil || file.IsLibrary || !file.IsAppCode || file.SmaliClass == nil {
		return false
	}
	if hasAndroidControlTechniqueSources(file) {
		return true
	}
	if canonicalUPIActivityName(file.SmaliClass.Name) != "" {
		return true
	}
	for _, field := range file.SmaliClass.Fields {
		switch strings.ToLower(field.Name) {
		case "upipin", "upipin1", "upipin2", "cardcvv", "cardnumber":
			return true
		}
	}
	for _, method := range file.SmaliClass.Methods {
		if namesSMSSynchronization(file.SmaliClass.Name, method.Name) || bankingRetrofitBodyRegister(&method) >= 0 {
			return true
		}
		if hasJavascriptInterfaceAnnotationInLines(method.Body) {
			return true
		}
		identity := strings.ToLower(file.SmaliClass.Name + " " + method.Name)
		if bankingLockCredentialMarker(file.SmaliClass.Name, method.Name) ||
			strings.Contains(identity, "alipaypasswordoverlay") || strings.Contains(identity, "wechatpasswordoverlay") ||
			strings.Contains(identity, "googleplayverifyoverlay") || strings.Contains(identity, "injectionconfigmanager") {
			return true
		}
		profileFields := map[string]bool{}
		methodHasSMSURI, methodHasContactsURI := false, false
		for _, literal := range method.StringConsts {
			value := strings.ToLower(strings.TrimSpace(literal.Value))
			if strings.HasPrefix(value, "content://sms") || strings.HasPrefix(value, "content://mms") {
				methodHasSMSURI = true
			}
			if strings.HasPrefix(value, "content://com.android.contacts") || strings.HasPrefix(value, "content://contacts") {
				methodHasContactsURI = true
			}
			if strings.HasPrefix(value, "content://sms") || strings.HasPrefix(value, "content://mms") ||
				strings.HasPrefix(value, "content://com.android.contacts") || strings.HasPrefix(value, "content://contacts") ||
				strings.Contains(value, "otp") ||
				strings.EqualFold(strings.TrimSpace(literal.Value), "LOCAL_SERVICE_INJECTION_TARGET") ||
				strings.EqualFold(literal.Value, "android.title") || strings.EqualFold(literal.Value, "android.text") || strings.EqualFold(literal.Value, "android.bigText") {
				return true
			}
			for _, field := range []string{"android_id", "deviceID", "modelName", "androidV", "isRooted", "batteryPercentage", "cpuArchitecture", "isSDCardAvailable"} {
				if strings.EqualFold(literal.Value, field) {
					profileFields[field] = true
				}
			}
		}
		for _, call := range method.Invokes {
			c := serviceClassDescriptor(call.Class)
			if bankingNativeCapability(call) ||
				c == "android/content/ContentResolver" && call.Method == "query" && (methodHasSMSURI || methodHasContactsURI) ||
				c == "android/telephony/SmsManager" && (call.Method == "sendTextMessage" || call.Method == "sendMultipartTextMessage") ||
				call.Method == "cancelNotification" || call.Method == "cancelAllNotifications" ||
				c == "android/telecom/TelecomManager" && call.Method == "placeCall" ||
				(call.Method == "startService" || call.Method == "startForegroundService") && strings.Contains(call.Params, "Landroid/content/Intent;") ||
				call.Method == "put" && (c == "java/util/Map" || c == "java/util/HashMap" || c == "java/util/LinkedHashMap") && len(profileFields) >= 3 ||
				c == "android/telephony/SmsMessage" && (call.Method == "getMessageBody" || call.Method == "getDisplayMessageBody") ||
				c == "android/provider/Telephony$Sms$Intents" && call.Method == "getMessagesFromIntent" ||
				c == "android/service/notification/StatusBarNotification" && call.Method == "getNotification" ||
				c == "android/telephony/TelephonyManager" || c == "android/telephony/SubscriptionInfo" ||
				c == "android/provider/Settings$Secure" && call.Method == "getString" ||
				c == "android/app/AlarmManager" ||
				c == "android/webkit/WebView" && (call.Method == "addJavascriptInterface" || call.Method == "loadUrl" || call.Method == "loadDataWithBaseURL") ||
				c == "com/google/firebase/database/Query" || c == "com/google/firebase/database/DatabaseReference" ||
				c == "android/app/NotificationManager" && (call.Method == "setNotificationPolicy" || call.Method == "setInterruptionFilter") {
				return true
			}
		}
	}
	return false
}

func bankingLockCredentialMarker(className, methodName string) bool {
	identity := strings.ToLower(className + " " + methodName)
	return strings.Contains(identity, "savelockpatternciphertoserver") ||
		strings.Contains(identity, "savelockpintoserver") ||
		strings.Contains(identity, "ciphercapturemanager") && strings.Contains(identity, "uploadciphertoserver")
}

func bankingManifestHasLauncher(manifest *axml.Manifest) bool {
	for _, activity := range manifest.Activities {
		for _, filter := range activity.IntentFilts {
			if slices.Contains(filter.Actions, manifestMainAction) && (slices.Contains(filter.Categories, manifestLauncherCat) || slices.Contains(filter.Categories, "android.intent.category.LEANBACK_LAUNCHER")) {
				return true
			}
		}
	}
	return false
}

func knownPackageImpersonationEvidence(result *types.AnalysisResult, manifest *axml.Manifest) []bankingWitness {
	owners := map[string][]string{"com.tencent.mm": {"wechat", "weixin", "微信"}, "com.whatsapp": {"whatsapp"}, "org.telegram.messenger": {"telegram"}, "com.instagram.android": {"instagram"}}
	aliases, known := owners[manifest.Package]
	if !known {
		return nil
	}
	label := manifest.Application.Label
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || canonicalArtifactPath(result.TargetDir, path) != "AndroidManifest.xml" {
			continue
		}
		for _, match := range file.Matches {
			if match.Category == types.CategoryManifestInfo && (match.Context == "Application label" || match.Text == "Application label") {
				label = match.Pattern
			}
		}
	}
	lower := strings.ToLower(label)
	if label == "" || strings.HasPrefix(label, "@") || slices.ContainsFunc(aliases, func(alias string) bool { return strings.Contains(lower, alias) }) {
		return nil
	}
	// A translated or renamed label is insufficient. Require a recognized
	// unrelated public-service/financial lure and foreign declared app code.
	unrelatedBrand := false
	for _, brand := range []string{"mparivahan", "parivahan", "sbi yono", "icici", "hdfc", "axis bank", "pan card", "aadhaar"} {
		unrelatedBrand = unrelatedBrand || strings.Contains(lower, brand)
	}
	if !unrelatedBrand {
		return nil
	}
	var foreign []string
	for _, group := range [][]axml.Component{manifest.Activities, manifest.Services, manifest.Receivers} {
		for _, component := range group {
			name := component.Name
			if strings.Contains(name, ".") && !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, manifest.Package+".") && !isStandardLibraryComponent(name) {
				foreign = append(foreign, name)
			}
		}
	}
	if len(foreign) == 0 {
		return nil
	}
	sort.Strings(foreign)
	return []bankingWitness{{finding.Location{File: "AndroidManifest.xml"}, fmt.Sprintf("Known package ID %s; label %q; foreign app components: %s", manifest.Package, label, strings.Join(uniqueStrings(foreign), ", "))}}
}
