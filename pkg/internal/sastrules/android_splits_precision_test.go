package sastrules

import "testing"

func TestAndroidHardcodedDoesNotFlagPlayBundleSplitsMetadata(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}

	data := []byte(`<?xml version="1.0" encoding="utf-8"?>
<splits>
    <module name="base">
        <language>
            <entry key="af" split="" />
            <entry key="fil" split="config.fil" />
            <entry key="pt-BR" split="config.pt_BR" />
        </language>
    </module>
</splits>`)
	for _, match := range engine.scanFile("res/xml/splits0.xml", data) {
		if match.RuleID == "android_hardcoded" {
			t.Fatalf("standard Play Bundle split metadata was reported as hardcoded data: %+v", match)
		}
	}
}

func TestAndroidHardcodedStillFlagsCredentialAssignments(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}

	for _, data := range []string{
		`<settings key="embedded-service-credential" />`,
		`<splits><module name="base"><language><entry key="embedded-service-credential" split="" /></language></module></splits>`,
		`<splits><module name="base"><language><entry key="af" split="" /><entry key="embedded-service-credential" split="" /></language></module></splits>`,
		`<splits><module name="base"><language><entry key="af" split="" /></language><settings password="real-password" /></module></splits>`,
		`<splits><module name="base"><language><entry key="af" split="" /></language></module></splits><settings password="real-password" />`,
		`<splits><module name="base"><language><entry key="en" split="password='real-password'" /></language></module></splits>`,
		`<splits><module name="password='real-password'"><language><entry key="en" split="" /></language></module></splits>`,
		`<?xml version="1.0" password="real-password"?><splits><module name="base"><language><entry key="en" split="" /></language></module></splits>`,
		`<splits><module name="base"><language><entry key="api_secret" split="" /></language></module></splits>`,
	} {
		t.Run(data, func(t *testing.T) {
			for _, match := range engine.scanFile("res/xml/splits0.xml", []byte(data)) {
				if match.RuleID == "android_hardcoded" {
					return
				}
			}
			t.Fatal("credential evidence was hidden by split metadata or filename")
		})
	}
}
