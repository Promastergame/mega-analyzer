package main

import (
	"path/filepath"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/certaudit"
	"mega-analyzer/pkg/internal/types"
)

// Keep evidence rather than the temporary APK, which the loader discards once
// the split contents are merged. Neither report should audit the wrapper ZIP.
type splitBaseCertificateEvidence struct {
	signing *types.APKSigningInfo
	audit   *certaudit.Report
}

func (a *App) inspectSplitBaseCertificates(apkPath, memberPath string) {
	evidence := &splitBaseCertificateEvidence{signing: apkloader.InspectAPKSigning(apkPath)}
	a.splitBaseCerts = evidence
	if evidence.signing == nil {
		return // the selected member did not have its own Android manifest
	}
	evidence.signing.Source = memberPath
	if a.opts != nil && (a.opts.EnableMediumAll || a.opts.EnableCertAudit) {
		if rep, err := certaudit.AnalyzeAPK(apkPath); err == nil {
			rep.APKSource = memberPath
			evidence.audit = rep
		}
	}
}

func (a *App) inspectOriginalAPKSigning() *types.APKSigningInfo {
	if a.splitBaseCerts != nil {
		return a.splitBaseCerts.signing
	}
	return apkloader.InspectAPKSigning(a.originalAPKPath)
}

func (a *App) certificateAudit(originalAPKPath string) *certaudit.Report {
	if a.splitBaseCerts != nil {
		if a.splitBaseCerts.audit == nil {
			return nil
		}
		// The sidecar sets its public target on a local copy.
		rep := *a.splitBaseCerts.audit
		return &rep
	}
	if !strings.EqualFold(filepath.Ext(originalAPKPath), ".apk") {
		return nil
	}
	rep, _ := certaudit.AnalyzeAPK(originalAPKPath)
	return rep
}
