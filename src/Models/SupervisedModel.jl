module SupervisedModel

using EvoTrees
using ..Types: FeatureVector, NUM_FEATURES

export SupervisedDetector, fit_supervised, predict_attack_prob

"""
Wrapper around EvoTrees GBDT with logistic loss for imbalanced feedback-driven classification.
"""
struct SupervisedDetector
    model::Any
    n_tp::Int
    n_fp::Int
    fp_weight::Float32
end

"""
Train EvoTrees logistic classifier on labeled feature matrix `X` (N x 16),
binary labels `y` (`0.0f0` = legitimate/FP, `1.0f0` = attack/TP), and sample weights `w`.
"""
function fit_supervised(
    X::Matrix{Float32},
    y::Vector{Float32},
    w::Vector{Float32};
    nrounds::Int=80,
    max_depth::Int=5,
    eta::Float32=0.12f0,
    fp_weight::Float32=2.5f0,
)::SupervisedDetector
    size(X, 2) == NUM_FEATURES || throw(ArgumentError("Expected $NUM_FEATURES features"))
    length(y) == size(X, 1) || throw(ArgumentError("Mismatched X and y lengths"))
    length(w) == size(X, 1) || throw(ArgumentError("Mismatched X and w lengths"))

    n_tp = count(v -> v >= 0.5f0, y)
    n_fp = length(y) - n_tp
    (n_tp >= 2 && n_fp >= 2) || throw(ArgumentError("Need at least 2 TP and 2 FP samples to fit supervised model"))

    config = EvoTreeRegressor(
        loss=:logloss,
        nrounds=nrounds,
        max_depth=max_depth,
        eta=eta,
        lambda=0.1f0,
        min_weight=1.0f0,
    )
    model = EvoTrees.fit(config; x_train=X, y_train=y, w_train=w)
    return SupervisedDetector(model, n_tp, n_fp, fp_weight)
end

"""
Predict attack probability in [0, 1] for a single FeatureVector using a reusable 1x16 buffer.
"""
function predict_attack_prob(det::SupervisedDetector, fv::FeatureVector, buf::Matrix{Float32})::Float32
    @inbounds for j in 1:NUM_FEATURES
        buf[1, j] = fv[j]
    end
    pred = EvoTrees.predict(det.model, buf)
    return clamp(Float32(pred[1]), 0.0f0, 1.0f0)
end

function predict_attack_prob(det::SupervisedDetector, fv::FeatureVector)::Float32
    buf = Matrix{Float32}(undef, 1, NUM_FEATURES)
    return predict_attack_prob(det, fv, buf)
end

end # module SupervisedModel
