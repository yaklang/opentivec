package vec

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
)

// EntityType identifies the predicted visitor class.
type EntityType string

const (
	TypeHumanBrowser EntityType = "human_browser"
	TypeMobileClient EntityType = "mobile_client"
	TypeGoodBot      EntityType = "good_bot"
	TypeHeadless     EntityType = "headless"
	TypeScriptClient EntityType = "script_client"
	TypeScanner      EntityType = "scanner"
	TypeAntiDetect   EntityType = "anti_detect"
)

const numEntityTypes = 7

var entityTypes = [numEntityTypes]EntityType{
	TypeHumanBrowser,
	TypeMobileClient,
	TypeGoodBot,
	TypeHeadless,
	TypeScriptClient,
	TypeScanner,
	TypeAntiDetect,
}

// AllEntityTypes returns a copy of all 7 supported EntityType labels in canonical order.
func AllEntityTypes() []EntityType {
	out := make([]EntityType, numEntityTypes)
	copy(out, entityTypes[:])
	return out
}

func entityTypeIndex(label EntityType) int {
	for i, t := range entityTypes {
		if t == label {
			return i
		}
	}
	return -1
}

// Prediction holds the full multi-class Softmax output for a visitor entity vector.
type Prediction struct {
	Label      EntityType
	Confidence float32
	Scores     map[EntityType]float32
}

// TypeClassifier is a pure-Go 7-class Softmax linear classifier over EVec128.
// It ships with calibrated prior weights for zero-shot accuracy on both 64d-only
// and 128d inputs, and supports online SGD training with L2 regularization.
type TypeClassifier struct {
	weights [numEntityTypes][Dim128]float32
	bias    [numEntityTypes]float32
	L2Reg   float32
}

// NewTypeClassifier creates a TypeClassifier initialized with calibrated built-in prior weights.
func NewTypeClassifier() *TypeClassifier {
	c := &TypeClassifier{
		L2Reg: 1e-4,
	}
	c.initPriors()
	return c
}

func (c *TypeClassifier) initPriors() {
	const (
		idxHuman    = 0
		idxMobile   = 1
		idxGoodBot  = 2
		idxHeadless = 3
		idxScript   = 4
		idxScanner  = 5
		idxAntiDet  = 6
	)

	// --- 0: TypeHumanBrowser ---
	c.bias[idxHuman] = -0.6
	w := &c.weights[idxHuman]
	w[DimHasUA] = 0.1
	w[DimUABrowserChrome] = 1.4
	w[DimUABrowserFirefox] = 1.4
	w[DimUABrowserSafari] = 1.4
	w[DimUABrowserEdge] = 1.4
	w[DimUAOSWindows] = 0.8
	w[DimUAOSMacOS] = 0.8
	w[DimUAOSLinux] = 0.7
	w[DimUAIsMobile] = -2.5
	w[DimUABrowserWebView] = -2.5
	w[DimUAIsGoodBot] = -5.0
	w[DimUAIsHeadless] = -5.0
	w[DimUAIsScriptLib] = -4.5
	w[DimUAIsScanner] = -5.5
	w[DimHeaderBrowserCompleteness] = 1.8
	w[DimHasAcceptLang] = 0.6
	w[DimHasAcceptEncodingBr] = 0.5
	w[DimHasSecFetch] = 0.6
	w[DimTLSALPNH2H3] = 0.5
	// One cross-layer mismatch is weak evidence on its own: TLS-terminating proxies drop ALPN and
	// enterprise browsers send odd header mixes, so it must not outweigh plain browser headers.
	w[DimCrossLayerHeaderMismatch] = -1.0
	w[DimCrossLayerTLSTCPMismatch] = -1.0
	w[DimFPCoverageRatio] = 1.0
	w[DimHasDeviceCookie] = 0.5
	w[DimDeviceAgeNorm] = 0.4
	w[DimFPLocaleTZMismatch] = -1.5
	w[DimIsTwinSplit] = -1.5
	w[DimAntiFPCanvasNoise] = -2.0
	w[DimAntiFPEnvMismatch] = -2.0
	w[DimAntiFPWorkerMismatch] = -2.0
	w[DimAntiFPProtoTamper] = -2.0
	w[DimAntiFPFingerprintChurn] = -2.0
	w[DimAntiFPWebDriver] = -2.5
	w[DimAntiFPChromeInconsistent] = -2.0
	w[DimAntiFPGPUOSMismatch] = -1.5
	w[DimAntiFPCompositeSeverity] = -2.5

	// --- 1: TypeMobileClient ---
	c.bias[idxMobile] = -0.9
	w = &c.weights[idxMobile]
	w[DimHasUA] = 0.1
	w[DimUAIsMobile] = 3.5
	w[DimUAOSAndroid] = 1.5
	w[DimUAOSiOS] = 1.5
	w[DimUABrowserWebView] = 2.0
	w[DimUABrowserChrome] = 0.5
	w[DimUABrowserSafari] = 0.6
	w[DimHeaderBrowserCompleteness] = 1.0
	w[DimHasAcceptLang] = 0.4
	w[DimUAIsGoodBot] = -6.0
	w[DimUAIsHeadless] = -5.0
	w[DimUAIsScriptLib] = -4.5
	w[DimUAIsScanner] = -5.5
	w[DimCrossLayerHeaderMismatch] = -1.0
	w[DimCrossLayerTLSTCPMismatch] = -1.0
	w[DimAntiFPCompositeSeverity] = -2.5
	w[DimAntiFPWebDriver] = -2.5

	// --- 2: TypeGoodBot ---
	c.bias[idxGoodBot] = -1.2
	w = &c.weights[idxGoodBot]
	w[DimUAIsGoodBot] = 6.5
	w[DimUAIsScanner] = -4.0
	w[DimUAIsHeadless] = -3.0
	w[DimUAIsScriptLib] = -2.0
	w[DimAntiFPCompositeSeverity] = -2.0

	// --- 3: TypeHeadless ---
	c.bias[idxHeadless] = -1.0
	w = &c.weights[idxHeadless]
	w[DimUAIsHeadless] = 6.0
	w[DimUAIsGoodBot] = -3.0
	w[DimUAIsScanner] = -3.0
	w[DimAntiFPWebDriver] = 3.8
	w[DimAntiFPChromeInconsistent] = 2.8
	w[DimAntiFPGPUOSMismatch] = 2.2
	w[DimFPMissingGraphics] = 1.6
	w[DimFPMissingAudio] = 1.0
	w[DimFPMissingFonts] = 0.8
	w[DimBehaviorBotCadence] = 1.2
	w[DimBehaviorCadenceCVInv] = 0.8
	w[DimHasAcceptLang] = -0.3

	// --- 4: TypeScriptClient ---
	c.bias[idxScript] = 0.2
	w = &c.weights[idxScript]
	w[DimUAIsScriptLib] = 5.5
	w[DimHeaderBrowserCompleteness] = -2.2
	w[DimHasAcceptLang] = -0.9
	w[DimHasSecFetch] = -1.0
	w[DimHasSecCHUA] = -0.8
	w[DimHasAcceptEncodingBr] = -0.5
	w[DimHasBrowserCtx] = -1.5
	w[DimUAIsGoodBot] = -3.5
	w[DimUAIsHeadless] = -3.0
	w[DimUAIsScanner] = -4.0
	w[DimUAIsMobile] = -1.5

	// --- 5: TypeScanner ---
	c.bias[idxScanner] = -1.2
	w = &c.weights[idxScanner]
	w[DimUAIsScanner] = 7.0
	w[DimHeaderBrowserCompleteness] = -1.0
	w[DimHasSecFetch] = -0.6
	w[DimUAIsGoodBot] = -3.5

	// --- 6: TypeAntiDetect ---
	c.bias[idxAntiDet] = -1.3
	w = &c.weights[idxAntiDet]
	// Cross-layer mismatches only corroborate: anti_detect needs browser-side anti-fingerprint
	// evidence, or both mismatches on a sparse header set.
	w[DimCrossLayerHeaderMismatch] = 2.0
	w[DimCrossLayerTLSTCPMismatch] = 2.0
	w[DimFPLocaleTZMismatch] = 2.2
	w[DimIsTwinSplit] = 2.2
	w[DimAntiFPCanvasNoise] = 2.8
	w[DimAntiFPEnvMismatch] = 2.8
	w[DimAntiFPWorkerMismatch] = 2.8
	w[DimAntiFPProtoTamper] = 2.8
	w[DimAntiFPFingerprintChurn] = 2.6
	w[DimAntiFPCompositeSeverity] = 3.2
	w[DimHistoryIsFlagged] = 0.8
	w[DimHistoryPriorBansNorm] = 0.8
	w[DimUAIsGoodBot] = -3.5
	w[DimUAIsScanner] = -3.5
	w[DimUAIsScriptLib] = -2.0
}

func (c *TypeClassifier) softmax(v EVec128) [numEntityTypes]float32 {
	var logits [numEntityTypes]float32
	maxLogit := float32(-math.MaxFloat32)
	for k := 0; k < numEntityTypes; k++ {
		sum := c.bias[k]
		wk := &c.weights[k]
		for j := 0; j < Dim128; j++ {
			sum += wk[j] * v[j]
		}
		logits[k] = sum
		if sum > maxLogit {
			maxLogit = sum
		}
	}

	var probs [numEntityTypes]float32
	var expSum float64
	for k := 0; k < numEntityTypes; k++ {
		e := math.Exp(float64(logits[k] - maxLogit))
		probs[k] = float32(e)
		expSum += e
	}
	invSum := float32(1.0 / expSum)
	for k := 0; k < numEntityTypes; k++ {
		probs[k] *= invSum
	}
	return probs
}

// PredictLabel returns the highest-probability EntityType and its confidence.
// This hot-path method performs zero heap allocations.
func (c *TypeClassifier) PredictLabel(v EVec128) (EntityType, float32) {
	probs := c.softmax(v)
	bestIdx := 0
	bestProb := probs[0]
	for k := 1; k < numEntityTypes; k++ {
		if probs[k] > bestProb {
			bestProb = probs[k]
			bestIdx = k
		}
	}
	return entityTypes[bestIdx], bestProb
}

// Predict returns the predicted EntityType, its confidence, and the full probability map.
func (c *TypeClassifier) Predict(v EVec128) Prediction {
	probs := c.softmax(v)
	scores := make(map[EntityType]float32, numEntityTypes)
	bestIdx := 0
	bestProb := probs[0]
	for k := 0; k < numEntityTypes; k++ {
		scores[entityTypes[k]] = probs[k]
		if probs[k] > bestProb {
			bestProb = probs[k]
			bestIdx = k
		}
	}
	return Prediction{
		Label:      entityTypes[bestIdx],
		Confidence: bestProb,
		Scores:     scores,
	}
}

// DefaultClassifierPriors returns the canonical 7-class EntityType label order and
// calibrated zero-shot prior biases and weights over EVec128.
func DefaultClassifierPriors() (
	labels [numEntityTypes]EntityType,
	bias [numEntityTypes]float32,
	weights [numEntityTypes][Dim128]float32,
) {
	c := NewTypeClassifier()
	return entityTypes, c.bias, c.weights
}

// Train performs one online SGD update on cross-entropy loss with L2 weight decay.
// Unknown labels or non-positive learning rates are ignored.
//
// Deprecated: Online in-process classifier mutation mixes inference and training.
// Train offline via train.TrainClassifier (or cmd/otv-train classifier) and serve read-only
// artifacts via infer.Classifier instead.
func (c *TypeClassifier) Train(v EVec128, label EntityType, lr float32) {
	c.TrainWeighted(v, label, lr, 1.0)
}

// TrainWeighted performs a sample-weighted online SGD update on cross-entropy loss with L2 decay.
//
// Deprecated: Online in-process classifier mutation mixes inference and training.
// Train offline via train.TrainClassifier (or cmd/otv-train classifier) and serve read-only
// artifacts via infer.Classifier instead.
func (c *TypeClassifier) TrainWeighted(v EVec128, label EntityType, lr, sampleWeight float32) {
	targetIdx := entityTypeIndex(label)
	if targetIdx < 0 || lr <= 0 || sampleWeight <= 0 {
		return
	}
	probs := c.softmax(v)
	l2 := c.L2Reg
	for k := 0; k < numEntityTypes; k++ {
		grad := probs[k]
		if k == targetIdx {
			grad -= 1.0
		}
		g := grad * sampleWeight
		c.bias[k] -= lr * g
		wk := &c.weights[k]
		for j := 0; j < Dim128; j++ {
			wk[j] -= lr * (g*v[j] + l2*wk[j])
		}
	}
}

type classifierJSON struct {
	Version int                             `json:"version"`
	Labels  [numEntityTypes]EntityType      `json:"labels"`
	L2Reg   float32                         `json:"l2_reg"`
	Bias    [numEntityTypes]float32         `json:"bias"`
	Weights [numEntityTypes][Dim128]float32 `json:"weights"`
}

// MarshalJSON serializes the classifier weights, biases, and regularization parameter.
func (c *TypeClassifier) MarshalJSON() ([]byte, error) {
	payload := classifierJSON{
		Version: 1,
		Labels:  entityTypes,
		L2Reg:   c.L2Reg,
		Bias:    c.bias,
		Weights: c.weights,
	}
	return json.Marshal(payload)
}

// UnmarshalJSON restores classifier weights and biases from JSON.
// Labels, bias and weights must have the exact dimensions.
func (c *TypeClassifier) UnmarshalJSON(data []byte) error {
	// encoding/json silently pads or truncates arrays, so decode slices.
	var payload struct {
		classifierJSON
		Labels  []EntityType `json:"labels"`
		Bias    []float32    `json:"bias"`
		Weights [][]float32  `json:"weights"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return err
	}
	if payload.Version != 1 {
		return errors.New("vec: unsupported classifier JSON version")
	}
	if !slices.Equal(payload.Labels, entityTypes[:]) {
		return errors.New("vec: classifier label layout mismatch")
	}
	if len(payload.Bias) != numEntityTypes || len(payload.Weights) != numEntityTypes {
		return fmt.Errorf("vec: classifier requires %d biases and weight rows (got %d and %d)",
			numEntityTypes, len(payload.Bias), len(payload.Weights))
	}
	var weights [numEntityTypes][Dim128]float32
	for k, row := range payload.Weights {
		if len(row) != Dim128 {
			return fmt.Errorf("vec: classifier requires %d weights for class %d (got %d)", Dim128, k, len(row))
		}
		weights[k] = [Dim128]float32(row)
	}
	c.L2Reg = payload.L2Reg
	c.bias = [numEntityTypes]float32(payload.Bias)
	c.weights = weights
	return nil
}
