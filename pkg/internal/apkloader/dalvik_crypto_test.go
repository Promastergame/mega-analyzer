package apkloader

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"testing"
)

func cryptoTestBytes(data []byte) emuValue {
	array := &emuArray{typeName: "[B", elements: make([]emuValue, len(data))}
	for i, b := range data {
		array.elements[i] = intValue(int64(int8(b)), false, "", false)
	}
	return emuValue{kind: emuArrayValue, array: array}
}

func cryptoTestObject(name string) emuValue {
	return emuValue{kind: emuObject, object: &emuObjectValue{typeName: name}}
}

func cryptoTestCall(t *testing.T, e *dalvikExecution, descriptor string, args ...emuValue) emuValue {
	t.Helper()
	value, _, ok := e.summarizeCall(descriptor, args)
	if !ok || e.result.Status == DalvikEmulationBudgetExhausted {
		t.Fatalf("pure call %s failed: %+v", descriptor, e.result)
	}
	return value
}

func TestDalvikPBKDF2AndAESCBCValueSummaries(t *testing.T) {
	e := &dalvikExecution{ctx: context.Background(), config: DefaultDalvikEmulatorConfig()}
	password := cryptoTestCall(t, e, "Ljava/lang/String;->toCharArray()[C", stringValue("password", "", false))
	spec := cryptoTestObject("Ljavax/crypto/spec/PBEKeySpec;")
	cryptoTestCall(t, e, "Ljavax/crypto/spec/PBEKeySpec;-><init>([C[BII)V", spec, password, cryptoTestBytes([]byte("salt")), intValue(1, false, "", false), intValue(128, false, "", false))
	factory := cryptoTestCall(t, e, "Ljavax/crypto/SecretKeyFactory;->getInstance(Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;", stringValue("PBKDF2WithHmacSHA1", "", false))
	key := cryptoTestCall(t, e, "Ljavax/crypto/SecretKeyFactory;->generateSecret(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;", factory, spec)
	encoded := cryptoTestCall(t, e, "Ljava/security/Key;->getEncoded()[B", key)
	keyBytes, ok := concreteByteArray(encoded)
	if !ok || hex.EncodeToString(keyBytes) != "0c60c80f961f0e71f3a9b524af601206" {
		t.Fatalf("RFC 6070 prefix mismatch: %x", keyBytes)
	}
	secret := cryptoTestObject("Ljavax/crypto/spec/SecretKeySpec;")
	cryptoTestCall(t, e, "Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V", secret, encoded, stringValue("AES", "", false))
	ivData := []byte("0123456789abcdef")
	iv := cryptoTestObject("Ljavax/crypto/spec/IvParameterSpec;")
	cryptoTestCall(t, e, "Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V", iv, cryptoTestBytes(ivData))
	decipher := cryptoTestCall(t, e, "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;", stringValue("AES/CBC/PKCS5Padding", "", false))
	cryptoTestCall(t, e, "Ljavax/crypto/Cipher;->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", decipher, intValue(2, false, "", false), secret, iv)
	plain := []byte("https://control.invalid/api")
	padding := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(padding)}, padding)...)
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, ivData).CryptBlocks(ciphertext, padded)
	recovered := cryptoTestCall(t, e, "Ljavax/crypto/Cipher;->doFinal([B)[B", decipher, cryptoTestBytes(ciphertext))
	got, ok := concreteByteArray(recovered)
	if !ok || !bytes.Equal(got, plain) {
		t.Fatalf("AES plaintext mismatch: %q", got)
	}
	// Deterministically forge a padding mismatch in the final plaintext block.
	badPlain := append([]byte(nil), padded...)
	badPlain[len(badPlain)-2] ^= 1
	cipher.NewCBCEncrypter(block, ivData).CryptBlocks(ciphertext, badPlain)
	if _, _, ok := e.summarizeCall("Ljavax/crypto/Cipher;->doFinal([B)[B", []emuValue{decipher, cryptoTestBytes(ciphertext)}); ok {
		t.Fatal("invalid PKCS#7 padding accepted")
	}
}

func TestDalvikCryptoRejectsUnknownParametersAndWork(t *testing.T) {
	e := &dalvikExecution{ctx: context.Background(), config: DefaultDalvikEmulatorConfig()}
	password := cryptoTestCall(t, e, "Ljava/lang/String;->toCharArray()[C", stringValue("pass", "", false))
	for _, iterations := range []int64{0, -1, 1_000_001} {
		args := []emuValue{cryptoTestObject("Ljavax/crypto/spec/PBEKeySpec;"), password, cryptoTestBytes([]byte("salt")), intValue(iterations, false, "", false), intValue(128, false, "", false)}
		if _, _, ok := e.summarizeCall("Ljavax/crypto/spec/PBEKeySpec;-><init>([C[BII)V", args); ok {
			t.Fatalf("invalid iteration count %d accepted", iterations)
		}
	}
	spec := cryptoTestObject("Ljavax/crypto/spec/PBEKeySpec;")
	cryptoTestCall(t, e, "Ljavax/crypto/spec/PBEKeySpec;-><init>([C[BII)V", spec, password, cryptoTestBytes([]byte("salt")), intValue(65536, false, "", false), intValue(128, false, "", false))
	factory := cryptoTestCall(t, e, "Ljavax/crypto/SecretKeyFactory;->getInstance(Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;", stringValue("PBKDF2WithHmacSHA1", "", false))
	value, _, _ := e.summarizeCall("Ljavax/crypto/SecretKeyFactory;->generateSecret(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;", []emuValue{factory, spec})
	if value.kind != emuUnknown || e.result.Status != DalvikEmulationBudgetExhausted {
		t.Fatalf("PBKDF2 work unbounded: %+v", e.result)
	}
	e = &dalvikExecution{ctx: context.Background(), config: DefaultDalvikEmulatorConfig()}
	for _, call := range []struct {
		descriptor string
		args       []emuValue
	}{
		{"Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;", []emuValue{stringValue("DES/ECB/NoPadding", "", false)}},
		{"Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V", []emuValue{cryptoTestObject("Ljavax/crypto/spec/SecretKeySpec;"), cryptoTestBytes([]byte("short")), stringValue("AES", "", false)}},
		{"Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;", []emuValue{stringValue("control.invalid", "", false)}},
		{"Ljava/lang/String;->getBytes(Ljava/lang/String;)[B", []emuValue{stringValue("hello", "", false), stringValue("unknown-charset", "", false)}},
	} {
		if _, _, ok := e.summarizeCall(call.descriptor, call.args); ok {
			t.Errorf("unsupported crypto/host parameter accepted: %s", call.descriptor)
		}
	}
}

func TestDalvikPureStringHelpersUseJavaHashAndLiteralSplit(t *testing.T) {
	e := &dalvikExecution{ctx: context.Background(), config: DefaultDalvikEmulatorConfig()}
	got := cryptoTestCall(t, e, "Ljava/lang/String;->hashCode()I", stringValue("a😀b", "", false))
	if got.i != 57849694 {
		t.Fatalf("hashCode did not use Java UTF-16: %d", got.i)
	}
	parts := cryptoTestCall(t, e, "Ljava/lang/String;->split(Ljava/lang/String;)[Ljava/lang/String;", stringValue("a<b<", "", false), stringValue("<", "", false))
	if len(parts.array.elements) != 2 || parts.array.elements[1].s != "b" {
		t.Fatalf("Java trailing empty split behavior lost: %+v", parts)
	}
	if _, _, ok := e.summarizeCall("Ljava/lang/String;->split(Ljava/lang/String;)[Ljava/lang/String;", []emuValue{stringValue("a.b", "", false), stringValue(".", "", false)}); ok {
		t.Fatal("regex delimiter was treated as a literal")
	}
}

func TestDalvikStatelessInstanceAndUnreachableCatch(t *testing.T) {
	// return p1.concat("/gate"); followed by an unreachable exception logger.
	method := ownedMethodForEmulator(4, []uint16{0x001a, 0, 0x206e, 0, 0x0003, 0x010c, 0x0111, 0x000d, 0x106e, 1, 0, 0x0111})
	method.MethodName, method.ReturnType, method.Parameters, method.InsSize = "decode", "Ljava/lang/String;", []string{"Ljava/lang/String;"}, 2
	method.References.Strings[0] = "/gate"
	method.References.Methods[0] = Method{ClassName: "Ljava/lang/String;", MethodName: "concat", Parameters: []string{"Ljava/lang/String;"}, ReturnType: "Ljava/lang/String;"}
	method.References.Methods[1] = Method{ClassName: "Ljava/lang/Throwable;", MethodName: "printStackTrace", ReturnType: "V"}
	method.InvokeArgs = map[uint32][]uint16{2: {3, 0}, 8: {0}}
	value, result, ok := EvaluateOwnedStatelessMethod(context.Background(), method, nil, nil, []OwnedStaticValue{{Kind: StaticString, String: "https://control.invalid"}}, DefaultDalvikEmulatorConfig())
	if !ok || value.String != "https://control.invalid/gate" {
		t.Fatalf("stateless pure normal path failed: %+v / %+v", value, result)
	}
	// Any reachable instance field read prevents synthesizing a stateless receiver.
	method.CodeUnits = []uint16{0x2054, 0, 0x0011}
	method.RawInsns = DecodeMethodIR(method.CodeUnits, nil)
	method.References.Fields[0] = Field{ClassName: method.ClassName, FieldName: "state", TypeName: "Ljava/lang/String;"}
	if _, _, ok := EvaluateOwnedStatelessMethod(context.Background(), method, nil, nil, []OwnedStaticValue{{Kind: StaticString, String: "known"}}, DefaultDalvikEmulatorConfig()); ok {
		t.Fatal("stateful instance accepted as stateless")
	}
}

func TestDalvikOwnedSingletonConstructorAndExactReceiver(t *testing.T) {
	ctor := ownedMethodForEmulator(1, []uint16{0x1070, 0, 0, 0x000e})
	ctor.ClassName, ctor.MethodName, ctor.ReturnType, ctor.InsSize = "Lcustom/Decoder;", "<init>", "V", 1
	ctor.References.Methods[0] = Method{ClassName: "Ljava/lang/Object;", MethodName: "<init>", ReturnType: "V"}
	ctor.InvokeArgs[0] = []uint16{0}
	clinit := ownedMethodForEmulator(1, []uint16{0x0022, 0, 0x1070, 0, 0, 0x0069, 0, 0x000e})
	clinit.ClassName, clinit.MethodName, clinit.ReturnType, clinit.AccessFlags = "Lcustom/Pool;", "<clinit>", "V", accessFlagStatic
	clinit.References.Types[0] = ctor.ClassName
	clinit.References.Methods[0] = Method{ClassName: ctor.ClassName, MethodName: "<init>", ReturnType: "V"}
	clinit.References.Fields[0] = Field{ClassName: clinit.ClassName, FieldName: "decoder", TypeName: ctor.ClassName}
	clinit.InvokeArgs[2] = []uint16{0}
	decoder := ownedMethodForEmulator(3, []uint16{0x001a, 0, 0x206e, 0, 0x0002, 0x000c, 0x0011})
	decoder.ClassName, decoder.MethodName, decoder.ReturnType, decoder.Parameters, decoder.InsSize = ctor.ClassName, "decode", "Ljava/lang/String;", []string{"Ljava/lang/String;"}, 2
	decoder.References.Strings[0] = "/gate"
	decoder.References.Methods[0] = Method{ClassName: "Ljava/lang/String;", MethodName: "concat", Parameters: []string{"Ljava/lang/String;"}, ReturnType: "Ljava/lang/String;"}
	decoder.InvokeArgs[2] = []uint16{2, 0}
	caller := ownedMethodForEmulator(2, []uint16{0x0062, 0, 0x011a, 0, 0x206e, 0, 0x0010, 0x010c, 0x0111})
	caller.AccessFlags, caller.ReturnType = accessFlagStatic, "Ljava/lang/String;"
	caller.References.Fields[0] = clinit.References.Fields[0]
	caller.References.Strings[0] = "https://control.invalid"
	caller.References.Methods[0] = Method{ClassName: decoder.ClassName, MethodName: decoder.MethodName, Parameters: decoder.Parameters, ReturnType: decoder.ReturnType}
	caller.InvokeArgs[4] = []uint16{0, 1}
	resolver := NewOwnedMethodResolver([]OwnedDEXMethod{ctor, clinit, decoder})
	statics := ReconstructStaticFields(context.Background(), resolver, NewOwnedStaticResolver(nil), DefaultDalvikEmulatorConfig())
	object, ok := statics.Resolve(clinit.References.Fields[0].Descriptor())
	if !ok || object.Kind != StaticObject || object.TypeName != ctor.ClassName {
		t.Fatalf("pure singleton constructor did not commit exact opaque type: %+v", object)
	}
	value, result, ok := EvaluateOwnedStaticMethod(context.Background(), caller, resolver, statics, nil, DefaultDalvikEmulatorConfig())
	if !ok || value.String != "https://control.invalid/gate" {
		t.Fatalf("pure singleton wrapper failed: %+v / %+v", value, result)
	}
	object.TypeName = "Lcustom/Other;"
	statics = NewOwnedStaticResolver(map[string]OwnedStaticValue{clinit.References.Fields[0].Descriptor(): object})
	if _, _, ok := EvaluateOwnedStaticMethod(context.Background(), caller, resolver, statics, nil, DefaultDalvikEmulatorConfig()); ok {
		t.Fatal("receiver with different concrete type accepted")
	}
}

func TestDalvikStaticPrefixKeepsOnlyProvenValuesBeforeUnknownEffect(t *testing.T) {
	method := ownedMethodForEmulator(2, []uint16{0x001a, 0, 0x206e, 0, 0x0001, 0x000c, 0x0071, 1, 0, 0x0011})
	method.AccessFlags, method.Parameters, method.ReturnType, method.InsSize = accessFlagStatic, []string{"Ljava/lang/String;"}, "Ljava/lang/String;", 1
	method.References.Strings[0] = "/gate"
	method.References.Methods[0] = Method{ClassName: "Ljava/lang/String;", MethodName: "concat", Parameters: []string{"Ljava/lang/String;"}, ReturnType: "Ljava/lang/String;"}
	method.References.Methods[1] = Method{ClassName: "Ljava/lang/Runtime;", MethodName: "getRuntime", ReturnType: "Ljava/lang/Runtime;"}
	method.InvokeArgs[2] = []uint16{1, 0}
	input := []OwnedStaticValue{{Kind: StaticString, String: "https://control.invalid"}}
	if _, _, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, input, DefaultDalvikEmulatorConfig()); ok {
		t.Fatal("impure method returned a pure-call value")
	}
	result := EvaluateOwnedStaticPrefix(context.Background(), method, nil, nil, input, DefaultDalvikEmulatorConfig())
	if result.Status != DalvikEmulationAbstained || len(result.RecoveredValues) != 1 || result.RecoveredValues[0].Value != "https://control.invalid/gate" || result.RecoveredValues[0].Offset != 2 || result.RecoveredValues[0].Source != "pure_prefix_call" {
		t.Fatalf("prefix provenance or stop boundary wrong: %+v", result)
	}
}

func TestDalvikVerifiedLazySingletonSummary(t *testing.T) {
	ctor := ownedMethodForEmulator(1, []uint16{0x1070, 0, 0, 0x000e})
	ctor.ClassName, ctor.MethodName, ctor.ReturnType, ctor.InsSize = "Lcustom/Lazy;", "<init>", "V", 1
	ctor.References.Methods[0] = Method{ClassName: "Ljava/lang/Object;", MethodName: "<init>", ReturnType: "V"}
	ctor.InvokeArgs[0] = []uint16{0}
	accessor := ownedMethodForEmulator(2, []uint16{0x001c, 0, 0x001d, 0x0162, 0, 0x0139, 10, 0x0122, 0, 0x1070, 0, 1, 0x0169, 0, 0x0128, 0x0162, 0, 0x001e, 0x0111})
	accessor.ClassName, accessor.MethodName, accessor.ReturnType, accessor.AccessFlags = ctor.ClassName, "instance", ctor.ClassName, accessFlagStatic
	accessor.References.Types[0] = ctor.ClassName
	accessor.References.Fields[0] = Field{ClassName: ctor.ClassName, FieldName: "instance", TypeName: ctor.ClassName}
	accessor.References.Methods[0] = Method{ClassName: ctor.ClassName, MethodName: ctor.MethodName, ReturnType: "V"}
	accessor.InvokeArgs[9] = []uint16{1}
	if _, ok := singletonAccessorShape(accessor, 512); !ok {
		t.Fatal("verified lazy singleton shape not recognized")
	}
	caller := ownedMethodForEmulator(1, []uint16{0x0071, 0, 0, 0x000c, 0x0011})
	caller.AccessFlags, caller.ReturnType = accessFlagStatic, ctor.ClassName
	caller.References.Methods[0] = Method{ClassName: accessor.ClassName, MethodName: accessor.MethodName, ReturnType: accessor.ReturnType}
	resolver := NewOwnedMethodResolver([]OwnedDEXMethod{ctor, accessor})
	value, result, ok := EvaluateOwnedStaticMethod(context.Background(), caller, resolver, NewOwnedStaticResolver(nil), nil, DefaultDalvikEmulatorConfig())
	if !ok || value.Kind != StaticObject || value.TypeName != ctor.ClassName {
		t.Fatalf("lazy singleton summary failed: %+v / %+v", value, result)
	}
	// A cache write to a different owner cannot be summarized as local identity.
	accessor.References.Fields[0] = Field{ClassName: "Lcustom/Other;", FieldName: "instance", TypeName: ctor.ClassName}
	if _, ok := singletonAccessorShape(accessor, 512); ok {
		t.Fatal("external singleton cache mutation accepted")
	}
}

func TestDalvikCachedCryptoObjectsAreDetachedOnEveryRead(t *testing.T) {
	method := ownedMethodForEmulator(1, []uint16{0x001a, 0, 0x1071, 0, 0, 0x000c, 0x0011})
	method.AccessFlags, method.MethodName, method.ReturnType = accessFlagStatic, "cipher", "Ljavax/crypto/Cipher;"
	method.References.Strings[0] = "AES/CBC/PKCS5Padding"
	method.References.Methods[0] = Method{ClassName: "Ljavax/crypto/Cipher;", MethodName: "getInstance", Parameters: []string{"Ljava/lang/String;"}, ReturnType: method.ReturnType}
	method.InvokeArgs[2] = []uint16{0}
	e := &dalvikExecution{ctx: context.Background(), method: method, config: DefaultDalvikEmulatorConfig(), session: &dalvikEmulationSession{
		resolver: NewOwnedMethodResolver([]OwnedDEXMethod{method}), active: make(map[string]struct{}), cache: make(map[string]emuValue), eligibility: make(map[string]methodEligibility),
	}}
	for i := 0; i < 3; i++ {
		value, reason, ok := e.summarizeAppCall(method.Descriptor(), nil, 0)
		if !ok || value.object == nil || value.object.crypto == nil || value.object.crypto.ready || len(value.object.crypto.key) != 0 {
			t.Fatalf("cache read %d shared mutated crypto state: %+v / %s", i, value, reason)
		}
		value.object.crypto.ready, value.object.crypto.key = true, []byte("changed by caller")
	}
}
