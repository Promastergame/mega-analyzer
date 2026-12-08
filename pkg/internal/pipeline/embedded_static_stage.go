package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"mega-analyzer/pkg/internal/apkloader"
)

// Sibling images may split a decoder, its constants and its callers across
// different DEX files. Share only the environment of their validated container;
// unrelated APKs and stages never contribute definitions to this resolver.
type embeddedStaticStage struct {
	payloads   []embeddedCodePayload
	indexes    map[string]*embeddedCodeIndex
	classes    []embeddedCodeClass
	prepared   bool
	assetsDone bool
	err        error
}

type embeddedStaticAssetWork struct {
	index *embeddedCodeIndex
	work  embeddedCodeWork
}

func (p *Pipeline) processStaticAssetStages(ctx context.Context, stages []embeddedStaticAssetWork) {
	if len(stages) == 0 {
		return
	}
	if ctx.Err() != nil {
		p.recordCodeRecoveryIssue("static asset decryption", "static asset recovery cancelled before evaluation; asset coverage is incomplete", true)
		return
	}
	// Asset evaluation has independent time and instruction limits and still
	// respects the overall analysis context. A large HTML resource must not
	// prevent later sibling DEX files from receiving their ordinary scan.
	assetCtx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	for _, stage := range stages {
		if assetCtx.Err() != nil {
			break
		}
		p.processStaticAssetStage(assetCtx, stage.index, stage.work)
	}
	if assetCtx.Err() != nil {
		p.recordCodeRecoveryIssue("static asset decryption", "static asset recovery budget exhausted; asset coverage is incomplete", true)
	}
}

func joinEmbeddedStaticStage(payloads []embeddedCodePayload) {
	if len(payloads) < 2 {
		return
	}
	stage := &embeddedStaticStage{}
	for _, payload := range payloads {
		if payload.kind != "dex" {
			return
		}
		stage.payloads = append(stage.payloads, payload)
	}
	for i := range payloads {
		payloads[i].staticStage = stage
	}
}

func (p *Pipeline) embeddedStageIndex(ctx context.Context, work embeddedCodeWork) (*embeddedCodeIndex, error) {
	stage := work.payload.staticStage
	if stage == nil {
		return newEmbeddedDEXIndexScope(ctx, work.payload.data, work.payload.source, work.payload.decrypted, work.original, p.filter)
	}
	if !stage.prepared {
		stage.prepared = true
		stage.indexes = make(map[string]*embeddedCodeIndex)
		var bundles []*apkloader.OwnedDEXBundle
		textBytes, codeUnits := 0, 0
		for _, payload := range stage.payloads {
			if ctx.Err() != nil {
				stage.err = ctx.Err()
				break
			}
			sum := sha256.Sum256(payload.data)
			hash := hex.EncodeToString(sum[:])
			if stage.indexes[hash] != nil {
				continue
			}
			index, err := newEmbeddedDEXIndexScope(ctx, payload.data, "recovered_code/"+hash+".dex", payload.decrypted, false, p.filter)
			if err != nil {
				stage.err = err
				break
			}
			for _, unit := range index.classes {
				textBytes += len(unit.ir)
			}
			for _, descriptor := range index.bundle.Resolver.Descriptors() {
				method, _ := index.bundle.Resolver.Resolve(descriptor)
				codeUnits += len(method.CodeUnits)
			}
			if textBytes > 64<<20 || codeUnits > 4<<20 || len(stage.classes)+len(index.classes) > embeddedCodeMaxClasses*8 {
				stage.err = fmt.Errorf("sibling DEX static environment budget exceeded")
				break
			}
			stage.indexes[hash] = index
			stage.classes = append(stage.classes, staticAssetSourceClasses(index)...)
			bundles = append(bundles, index.bundle)
		}
		if stage.err == nil {
			merged := mergeEmbeddedStaticBundles(ctx, bundles)
			for _, index := range stage.indexes {
				index.bundle.Resolver, index.bundle.Statics = merged.Resolver, merged.Statics
				index.bundle.ClassInitializers = merged.ClassInitializers
				index.bundle.StaticReconstruction = merged.StaticReconstruction
			}
		}
		stage.payloads = nil
	}
	if stage.err != nil {
		// A failed shared environment must not prevent ordinary class scanning.
		p.recordCodeRecoveryIssue(work.payload.source, stage.err.Error(), strings.Contains(stage.err.Error(), "budget"))
		return newEmbeddedDEXIndexScope(ctx, work.payload.data, work.payload.source, work.payload.decrypted, work.original, p.filter)
	}
	sum := sha256.Sum256(work.payload.data)
	return stage.indexes[hex.EncodeToString(sum[:])], nil
}

func mergeEmbeddedStaticBundles(ctx context.Context, bundles []*apkloader.OwnedDEXBundle) *apkloader.OwnedDEXBundle {
	var methods []apkloader.OwnedDEXMethod
	var classes []apkloader.OwnedClassInit
	values := make(map[string]apkloader.OwnedStaticValue)
	duplicateClasses := make(map[string]bool)
	owners := make(map[string]int)
	for bi, bundle := range bundles {
		for _, class := range bundle.Classes {
			if owner, exists := owners[class.ClassName]; exists && owner != bi {
				duplicateClasses[class.ClassName] = true
			}
			owners[class.ClassName] = bi
		}
		for _, descriptor := range bundle.Resolver.Descriptors() {
			method, _ := bundle.Resolver.Resolve(descriptor)
			if owner, exists := owners[method.ClassName]; exists && owner != bi {
				duplicateClasses[method.ClassName] = true
			}
			owners[method.ClassName] = bi
		}
		for _, descriptor := range bundle.ClassInitializers.Classes() {
			if owner, exists := owners[descriptor]; exists && owner != bi {
				duplicateClasses[descriptor] = true
			}
			owners[descriptor] = bi
		}
	}
	for _, bundle := range bundles {
		for _, descriptor := range bundle.Resolver.Descriptors() {
			method, _ := bundle.Resolver.Resolve(descriptor)
			if !duplicateClasses[method.ClassName] {
				methods = append(methods, method)
			}
		}
		for _, name := range bundle.ClassInitializers.Classes() {
			if !duplicateClasses[name] {
				class, _ := bundle.ClassInitializers.Resolve(name)
				classes = append(classes, class)
			}
		}
		for descriptor, value := range bundle.Statics.Values() {
			name := strings.SplitN(descriptor, "->", 2)[0]
			if !duplicateClasses[name] {
				values[descriptor] = value
			}
		}
	}
	sort.Slice(methods, func(i, j int) bool { return methods[i].Descriptor() < methods[j].Descriptor() })
	bundle := &apkloader.OwnedDEXBundle{Resolver: apkloader.NewOwnedMethodResolver(methods), ClassInitializers: apkloader.NewOwnedClassInitResolver(classes)}
	// A field read can sit in a helper owned by a different sibling. Rebuild
	// those dependencies after joining the method graph, so a failed early
	// initialization cannot hide constants which become available later.
	for i := range classes {
		dependencies := make(map[string]bool)
		for _, dependency := range classes[i].Dependencies {
			dependencies[dependency] = true
		}
		seen := make(map[string]bool)
		pending := []string{classes[i].Initializer}
		for len(pending) > 0 && len(seen) < 1024 {
			descriptor := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			if seen[descriptor] {
				continue
			}
			seen[descriptor] = true
			method, found := bundle.Resolver.Resolve(descriptor)
			if !found {
				continue
			}
			for _, raw := range method.RawInsns {
				if raw.Op >= 0x60 && raw.Op <= 0x66 {
					if field, found := method.References.Fields[raw.RefIdx]; found && field.ClassName != classes[i].ClassName {
						dependencies[field.ClassName] = true
					}
				}
				if raw.IsInvoke() {
					if callee, found := method.References.Methods[raw.RefIdx]; found && !seen[callee.Descriptor()] {
						pending = append(pending, callee.Descriptor())
					}
				}
			}
		}
		classes[i].Dependencies = nil
		for dependency := range dependencies {
			classes[i].Dependencies = append(classes[i].Dependencies, dependency)
		}
	}
	bundle.ClassInitializers = apkloader.NewOwnedClassInitResolver(classes)
	config := embeddedPureConfig()
	// Obfuscated initializers commonly populate many independent constants.
	// Keep their entire transaction bounded without inheriting the small
	// standalone emulator allocation limit, which rolls every field back.
	config.MaxSteps = 1_000_000
	config.MaxAllocations = 2048
	config.MaxInterproceduralMethods = 2048
	bundle.StaticReconstruction = apkloader.ReconstructStaticFieldsWithClasses(ctx, bundle.Resolver, bundle.ClassInitializers, apkloader.NewOwnedStaticResolver(values), config)
	bundle.Statics = bundle.StaticReconstruction.Resolver
	return bundle
}

func (p *Pipeline) processStaticAssetStage(ctx context.Context, index *embeddedCodeIndex, work embeddedCodeWork) {
	// Asset discovery needs only the owned code and constants. Construct a
	// separate view without copying the scan workers' used fold mutex/cache.
	view := embeddedCodeIndex{bundle: index.bundle, source: index.source, hash: index.hash,
		classes: staticAssetSourceClasses(index)}
	if stage := work.payload.staticStage; stage != nil && stage.err == nil {
		if stage.assetsDone {
			return
		}
		stage.assetsDone = true
		view.classes = stage.classes
	}
	for _, asset := range recoverStaticXORAssets(ctx, &view, work.assets) {
		asset.Owner, asset.ParentSHA256 = p.staticAssetContainer(work)
		p.processStaticRecoveredAsset(ctx, asset)
	}
	if view.staticAssetBudgeted {
		index.staticAssetBudgeted = true
		p.recordCodeRecoveryIssue(index.source, "static asset recovery budget exhausted; asset coverage is incomplete", true)
	}
}

// Detector paths stay apktool-compatible inside an index. Asset evidence uses
// the corresponding scanned class path, preserving the DEX that owns it even
// when sibling indexes share class names and a merged static environment.
func staticAssetSourceClasses(index *embeddedCodeIndex) []embeddedCodeClass {
	classes := append([]embeddedCodeClass(nil), index.classes...)
	if !strings.HasPrefix(index.source, "recovered_code/") {
		return classes
	}
	for i := range classes {
		if class := classes[i].class; class != nil {
			classes[i].path = index.source + "#code/" + strings.Trim(strings.ReplaceAll(class.Name, ".", "/"), "L;") + ".smali"
		}
	}
	return classes
}
