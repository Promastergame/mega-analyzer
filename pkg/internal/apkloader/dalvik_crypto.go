package apkloader

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"net"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// These are value summaries of a small pure Java API subset. No Java classes,
// providers, application code or host cryptographic services are instantiated.
type emuCryptoObject struct {
	kind       string
	algorithm  string
	password   []byte
	salt       []byte
	iterations int
	keyBits    int
	key        []byte
	iv         []byte
	ready      bool
}

func pureCryptoAllocation(name string) bool {
	switch name {
	case "Ljavax/crypto/spec/PBEKeySpec;", "Ljavax/crypto/spec/SecretKeySpec;", "Ljavax/crypto/spec/IvParameterSpec;":
		return true
	}
	return false
}

func isPureStringCryptoDescriptor(desc string) bool {
	switch desc {
	case "Ljava/lang/String;->getBytes()[B",
		"Ljava/lang/String;->hashCode()I",
		"Ljava/lang/String;->isEmpty()Z",
		"Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z",
		"Ljava/lang/String;->equals(Ljava/lang/Object;)Z",
		"Ljava/lang/String;->getBytes(Ljava/lang/String;)[B",
		"Ljava/lang/String;->getBytes(Ljava/nio/charset/Charset;)[B",
		"Ljava/lang/String;->replace(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;",
		"Ljava/lang/String;->split(Ljava/lang/String;)[Ljava/lang/String;",
		"Ljava/lang/String;-><init>([BLjava/lang/String;)V":
		return true
	}
	return false
}

func isPureCryptoDescriptor(desc string) bool {
	switch desc {
	case "Ljavax/crypto/spec/PBEKeySpec;-><init>([C[BII)V",
		"Ljavax/crypto/SecretKeyFactory;->getInstance(Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;",
		"Ljavax/crypto/SecretKeyFactory;->generateSecret(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;",
		"Ljavax/crypto/SecretKey;->getEncoded()[B",
		"Ljava/security/Key;->getEncoded()[B",
		"Ljavax/crypto/spec/SecretKeySpec;->getEncoded()[B",
		"Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V",
		"Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V",
		"Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;",
		"Landroid/util/Base64;->decode([BI)[B",
		"Ljava/lang/Object;-><init>()V",
		"Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;",
		"Ljava/net/InetAddress;->getHostAddress()Ljava/lang/String;",
		"Ljavax/crypto/Cipher;->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
		"Ljavax/crypto/Cipher;->doFinal([B)[B":
		return true
	}
	return false
}

func cryptoObject(value emuValue, kind string) (*emuCryptoObject, bool) {
	if value.kind != emuObject || value.object == nil || value.object.crypto == nil || value.object.crypto.kind != kind {
		return nil, false
	}
	return value.object.crypto, true
}

func cryptoReceiver(value emuValue, name string) bool {
	return value.kind == emuObject && value.object != nil && value.object.typeName == name && value.object.crypto == nil
}

func statelessReceiver(value emuValue, name string) bool {
	return value.kind == emuObject && value.object != nil && value.object.typeName == name && value.object.owned && value.object.builder == nil && value.object.crypto == nil
}

func (e *dalvikExecution) cryptoValue(name string, object *emuCryptoObject, op string) emuValue {
	if !e.reserve(1, 64+len(object.key)+len(object.iv)+len(object.password)+len(object.salt)) {
		return emuValue{}
	}
	return emuValue{kind: emuObject, object: &emuObjectValue{typeName: name, crypto: object}, transformed: true, ops: []string{op}}
}

func (e *dalvikExecution) cryptoByteArray(data []byte, op string, inputs ...emuValue) (emuValue, bool) {
	if len(data) > e.config.MaxArrayElements || len(data) > e.config.MaxAllocatedBytes/8 || !e.reserve(1, len(data)*8) {
		return emuValue{}, false
	}
	array := &emuArray{typeName: "[B", elements: make([]emuValue, len(data))}
	for i, b := range data {
		array.elements[i] = intValue(int64(int8(b)), false, op, true)
	}
	return emuValue{kind: emuArrayValue, array: array, transformed: true, ops: append(combineOps(inputs...), op)}, true
}

func concreteByteArray(value emuValue) ([]byte, bool) {
	if value.kind != emuArrayValue || value.array == nil || value.array.typeName != "[B" {
		return nil, false
	}
	data := make([]byte, len(value.array.elements))
	for i, element := range value.array.elements {
		if !isIntegral(element) || element.i < -128 || element.i > 127 {
			return nil, false
		}
		data[i] = byte(element.i)
	}
	return data, true
}

func concretePassword(value emuValue) ([]byte, bool) {
	if value.kind != emuArrayValue || value.array == nil || value.array.typeName != "[C" {
		return nil, false
	}
	chars := make([]uint16, len(value.array.elements))
	for i, element := range value.array.elements {
		if !isIntegral(element) || element.i < 0 || element.i > 65535 {
			return nil, false
		}
		chars[i] = uint16(element.i)
	}
	// Reject unpaired UTF-16 surrogates instead of silently changing a password.
	for i := 0; i < len(chars); i++ {
		if chars[i] >= 0xd800 && chars[i] <= 0xdbff {
			if i+1 >= len(chars) || chars[i+1] < 0xdc00 || chars[i+1] > 0xdfff {
				return nil, false
			}
			i++
		} else if chars[i] >= 0xdc00 && chars[i] <= 0xdfff {
			return nil, false
		}
	}
	return []byte(string(utf16.Decode(chars))), true
}

func (e *dalvikExecution) summarizeCryptoCall(desc string, args []emuValue) (emuValue, bool, bool) {
	op := "pure-call:" + desc
	fail := func() (emuValue, bool, bool) { return emuValue{}, false, false }
	switch desc {
	case "Ljava/lang/Object;-><init>()V":
		if len(args) == 1 && args[0].object != nil && statelessReceiver(args[0], args[0].object.typeName) {
			return emuValue{}, true, true
		}
	case "Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;":
		if len(args) == 1 && args[0].kind == emuString {
			if ip := net.ParseIP(args[0].s); ip != nil && ip.To4() != nil {
				return e.cryptoValue("Ljava/net/InetAddress;", &emuCryptoObject{kind: "numeric-ip", algorithm: ip.String()}, op), false, true
			}
		}
	case "Ljava/net/InetAddress;->getHostAddress()Ljava/lang/String;":
		if len(args) == 1 {
			if ip, ok := cryptoObject(args[0], "numeric-ip"); ok {
				return e.boundedString(ip.algorithm, op, args...), false, true
			}
		}
	case "Landroid/util/Base64;->decode([BI)[B":
		if len(args) == 2 && isIntegral(args[1]) {
			data, ok := concreteByteArray(args[0])
			if ok {
				decoded, err := decodeAndroidBase64(string(data), args[1].i)
				if err == nil {
					value, valid := e.cryptoByteArray(decoded, op, args...)
					return value, false, valid
				}
			}
		}
	case "Ljava/lang/String;->hashCode()I":
		if len(args) == 1 && args[0].kind == emuString {
			var hash int32
			for _, unit := range utf16.Encode([]rune(args[0].s)) {
				hash = 31*hash + int32(unit)
			}
			return intValue(int64(hash), false, op, true), false, true
		}
	case "Ljava/lang/String;->isEmpty()Z":
		if len(args) == 1 && args[0].kind == emuString {
			var value int64
			if args[0].s == "" {
				value = 1
			}
			return intValue(value, false, op, true), false, true
		}
	case "Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z", "Ljava/lang/String;->equals(Ljava/lang/Object;)Z":
		if len(args) == 2 && args[0].kind == emuString && (args[1].kind == emuString || args[1].kind == emuNull && strings.Contains(desc, "equals")) {
			var value int64
			if args[1].kind == emuString && (strings.Contains(desc, "contains") && strings.Contains(args[0].s, args[1].s) || strings.Contains(desc, "equals") && args[0].s == args[1].s) {
				value = 1
			}
			return intValue(value, false, op, true), false, true
		}
	case "Ljava/lang/String;->getBytes()[B", "Ljava/lang/String;->getBytes(Ljava/lang/String;)[B", "Ljava/lang/String;->getBytes(Ljava/nio/charset/Charset;)[B":
		if (len(args) != 1 && len(args) != 2) || args[0].kind != emuString || !utf8.ValidString(args[0].s) {
			return fail()
		}
		if len(args) == 2 && (args[1].kind != emuString || !strings.EqualFold(args[1].s, "UTF-8")) {
			return fail()
		}
		value, ok := e.cryptoByteArray([]byte(args[0].s), op, args...)
		return value, false, ok
	case "Ljava/lang/String;-><init>([BLjava/lang/String;)V":
		if len(args) == 3 && args[0].kind == emuObject && args[0].object != nil && args[0].object.typeName == "Ljava/lang/String;" && args[2].kind == emuString && strings.EqualFold(args[2].s, "UTF-8") {
			data, ok := concreteByteArray(args[1])
			if ok && utf8.Valid(data) && len(data) <= e.config.MaxStringBytes {
				args[0] = e.boundedString(string(data), op, args[1:]...)
				return emuValue{}, true, true
			}
		}
	case "Ljava/lang/String;->replace(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;":
		if len(args) == 3 && args[0].kind == emuString && args[1].kind == emuString && args[2].kind == emuString {
			if args[1].s == "" && args[2].s != "" {
				for _, character := range args[0].s {
					if character > 0xffff {
						return fail() // Java inserts between UTF-16 units, including surrogate pairs.
					}
				}
			}
			count := strings.Count(args[0].s, args[1].s)
			if len(args[2].s) > len(args[1].s) && count > (e.config.MaxStringBytes-len(args[0].s))/(len(args[2].s)-len(args[1].s)) {
				return fail()
			}
			return e.boundedString(strings.ReplaceAll(args[0].s, args[1].s, args[2].s), op, args...), false, true
		}
	case "Ljava/lang/String;->split(Ljava/lang/String;)[Ljava/lang/String;":
		if len(args) != 2 || args[0].kind != emuString || args[1].kind != emuString || args[1].s == "" || strings.ContainsAny(args[1].s, `\.^$|?*+()[]{}`) {
			return fail()
		}
		count := strings.Count(args[0].s, args[1].s) + 1
		if count > e.config.MaxArrayElements || !e.reserve(1, count*32+len(args[0].s)) {
			return fail()
		}
		parts := strings.Split(args[0].s, args[1].s)
		// Java's split(regex) drops trailing empty strings, except for an empty input.
		if args[0].s != "" {
			for len(parts) > 0 && parts[len(parts)-1] == "" {
				parts = parts[:len(parts)-1]
			}
		}
		array := &emuArray{typeName: "[Ljava/lang/String;", elements: make([]emuValue, len(parts))}
		for i, part := range parts {
			array.elements[i] = e.boundedString(part, op, args...)
		}
		return emuValue{kind: emuArrayValue, array: array, transformed: true, ops: []string{op}}, false, true
	case "Ljavax/crypto/spec/PBEKeySpec;-><init>([C[BII)V":
		if len(args) != 5 || !cryptoReceiver(args[0], "Ljavax/crypto/spec/PBEKeySpec;") || !isIntegral(args[3]) || !isIntegral(args[4]) {
			return fail()
		}
		password, passwordOK := concretePassword(args[1])
		salt, saltOK := concreteByteArray(args[2])
		iterations, bits := args[3].i, args[4].i
		if !passwordOK || !saltOK || len(salt) == 0 || len(password) > 4096 || len(salt) > 4096 || iterations <= 0 || iterations > 1_000_000 || (bits != 128 && bits != 192 && bits != 256) {
			return fail()
		}
		if !e.reserve(0, len(password)+len(salt)) {
			return emuValue{}, false, true
		}
		args[0].object.crypto = &emuCryptoObject{kind: "pbe", password: password, salt: salt, iterations: int(iterations), keyBits: int(bits)}
		return emuValue{}, true, true
	case "Ljavax/crypto/SecretKeyFactory;->getInstance(Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;":
		if len(args) == 1 && args[0].kind == emuString && strings.EqualFold(args[0].s, "PBKDF2WithHmacSHA1") {
			return e.cryptoValue("Ljavax/crypto/SecretKeyFactory;", &emuCryptoObject{kind: "factory", algorithm: "PBKDF2WithHmacSHA1"}, op), false, true
		}
	case "Ljavax/crypto/SecretKeyFactory;->generateSecret(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;":
		if len(args) != 2 {
			return fail()
		}
		_, factoryOK := cryptoObject(args[0], "factory")
		spec, specOK := cryptoObject(args[1], "pbe")
		if !factoryOK || !specOK {
			return fail()
		}
		work := spec.iterations * ((spec.keyBits/8 + sha1.Size - 1) / sha1.Size)
		if work > e.config.MaxSteps-e.result.Steps {
			e.stop(DalvikEmulationBudgetExhausted, "PBKDF2 work budget exhausted")
			return emuValue{}, false, true
		}
		if e.ctx != nil && e.ctx.Err() != nil {
			e.stop(DalvikEmulationCancelled, "PBKDF2 cancelled")
			return emuValue{}, false, true
		}
		e.result.Steps += work
		key, err := pbkdf2.Key(sha1.New, string(spec.password), spec.salt, spec.iterations, spec.keyBits/8)
		if err != nil {
			return fail()
		}
		return e.cryptoValue("Ljavax/crypto/SecretKey;", &emuCryptoObject{kind: "key", algorithm: "AES", key: key}, op), false, true
	case "Ljavax/crypto/SecretKey;->getEncoded()[B", "Ljava/security/Key;->getEncoded()[B", "Ljavax/crypto/spec/SecretKeySpec;->getEncoded()[B":
		if len(args) == 1 {
			if key, ok := cryptoObject(args[0], "key"); ok {
				value, valid := e.cryptoByteArray(key.key, op, args...)
				return value, false, valid
			}
		}
	case "Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V":
		if len(args) == 3 && cryptoReceiver(args[0], "Ljavax/crypto/spec/SecretKeySpec;") && args[2].kind == emuString && strings.EqualFold(args[2].s, "AES") {
			if key, ok := concreteByteArray(args[1]); ok && (len(key) == 16 || len(key) == 24 || len(key) == 32) && e.reserve(0, len(key)) {
				args[0].object.crypto = &emuCryptoObject{kind: "key", algorithm: "AES", key: key}
				return emuValue{}, true, true
			}
		}
	case "Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V":
		if len(args) == 2 && cryptoReceiver(args[0], "Ljavax/crypto/spec/IvParameterSpec;") {
			if iv, ok := concreteByteArray(args[1]); ok && len(iv) == aes.BlockSize && e.reserve(0, len(iv)) {
				args[0].object.crypto = &emuCryptoObject{kind: "iv", iv: iv}
				return emuValue{}, true, true
			}
		}
	case "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;":
		if len(args) == 1 && args[0].kind == emuString && strings.EqualFold(args[0].s, "AES/CBC/PKCS5Padding") {
			return e.cryptoValue("Ljavax/crypto/Cipher;", &emuCryptoObject{kind: "cipher", algorithm: "AES/CBC/PKCS5Padding"}, op), false, true
		}
	case "Ljavax/crypto/Cipher;->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V":
		if len(args) != 4 || !isIntegral(args[1]) || args[1].i != 2 {
			return fail()
		}
		object, cipherOK := cryptoObject(args[0], "cipher")
		key, keyOK := cryptoObject(args[2], "key")
		iv, ivOK := cryptoObject(args[3], "iv")
		if cipherOK && keyOK && ivOK && e.reserve(0, len(key.key)+len(iv.iv)) {
			object.key, object.iv, object.ready = append([]byte(nil), key.key...), append([]byte(nil), iv.iv...), true
			return emuValue{}, true, true
		}
	case "Ljavax/crypto/Cipher;->doFinal([B)[B":
		if len(args) != 2 {
			return fail()
		}
		object, cipherOK := cryptoObject(args[0], "cipher")
		data, dataOK := concreteByteArray(args[1])
		if !cipherOK || !object.ready || !dataOK || len(data) == 0 || len(data)%aes.BlockSize != 0 || len(data) > 1<<20 || len(data) > e.config.MaxAllocatedBytes/8 || !e.reserve(1, len(data)) {
			return fail()
		}
		block, err := aes.NewCipher(object.key)
		if err != nil || len(object.iv) != aes.BlockSize {
			return fail()
		}
		plain := make([]byte, len(data))
		cipher.NewCBCDecrypter(block, object.iv).CryptBlocks(plain, data)
		padding := int(plain[len(plain)-1])
		if padding < 1 || padding > aes.BlockSize || padding > len(plain) {
			return fail()
		}
		for _, value := range plain[len(plain)-padding:] {
			if int(value) != padding {
				return fail()
			}
		}
		value, ok := e.cryptoByteArray(plain[:len(plain)-padding], op, args...)
		return value, false, ok
	}
	return fail()
}
