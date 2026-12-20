import {
    estrogenAbsorptionKernel,
    type EstrogenAmounts,
} from './estradiolMetabolites';

/**
 * 4hcEXP: experimental 4-compartment physiological sublingual estradiol PK model.
 *
 * State vector (in mg E2 molar equivalents, ordered as a reversible tridiagonal chain):
 *   x = [A2p, A2c, A1, AS]^T
 *   - A2p: peripheral tissue E2 compartment (Vp = 0.78 L/kg, scales ~ W^1.0)
 *   - A2c: central serum/plasma-equilibrating E2 compartment (Vc = 0.38 L/kg, scales ~ W^1.0)
 *          (Vss = Vc + Vp = 1.16 L/kg, anchored to Bayer Progynova SmPC IV Vd ~ 1 L/kg
 *           so mucosal peaks exhibit the observed 1–4 h bi-exponential cliff rather than
 *           collapsing into a broad 2 L/kg single-pool slope)
 *   - A1:  estrone (E1) reversible metabolic pool
 *   - AS:  estrone sulfate (E1S) + enterohepatic conjugate recirculation slow reservoir
 *
 * Allometric body-weight scaling (relative to refWeightKg = 70 kg):
 *   - Distribution volumes scale linearly with weight: Vc(W), Vp(W) ~ W^1.0
 *     (handled transparently by the engine's division by bodyWeightKG).
 *   - Clearances & inter-compartmental transfer scale allometrically: CL(W), Q(W) ~ W^0.75,
 *     so first-order rate constants scale as (W / W_ref)^(-0.25) and half-lives as (W / W_ref)^0.25.
 *   - Consequently, acute mucosal bolus peaks scale near W^(-1.0) (smaller central volume
 *     and reduced peripheral adipose sink in 45–50 kg users produce steeper spikes), whereas
 *     total AUC scales as W^(-0.75) rather than over-extrapolating linearly as W^(-1.0).
 *
 * Literature grounding:
 *   - Physiological plasma MCR (~56 L/h at 70 kg) & IV E2/EV distribution (Vd ~ 1 L/kg):
 *     Kuhl 2005, Düsterberg et al. 1982/1985, Kuhnz et al. 1993/1999, Vree & Timmer 1998,
 *     Longcope et al. 1985, Ruder et al. 1972, Bayer Progynova SmPC, Novo Nordisk Estrofem SmPC.
 *   - Oral/swallowed EV (Progynova) LC-MS/MS reference & steady-state troughs:
 *     Zhang et al. 2024 China Phase 1 BE (PMC11246651: 1 mg fasting Cmax ~18.1–20.5 pg/mL,
 *     Tmax ~8–10 h, t1/2 ~14.5 h, 24 h ~8–10.7 pg/mL), Hiransuthikul et al. iFACT /
 *     iFACT-3 (60.3 kg trans women on CPA, 2 mg EV steady state), Femoston & Progynova SmPC.
 *   - Sublingual/buccal E2/EV rapid peak, bi-exponential decline, and multi-dose troughs:
 *     Burnier et al. 1981, Price et al. 1997, Pines et al. 1999, Loftsson HPbCD tablets,
 *     Doll et al. 2022, Yaish et al. 2023 (PMC10732161), Cortez et al. 2024 (TREAT RCT),
 *     Kariyawasam et al. 2025, Bar-On et al. 2026 (QID free Protein S -22%).
 *
 * This is an experimental literature-informed approximation, NOT an individual
 * population-PK fit. Real-world E2 exhibits wide inter-individual CV (35–65%+),
 * single-dose mucosal saturation above ~1–2 mg, high-SHBG free-E2 reduction in
 * low-BMI phenotypes, and assay bias under high E1. See docs/sublingual-model-review.md.
 */

export const ESTROGEN_4C_EXP_PARAMS = Object.freeze({
    refWeightKg: 70,          // Allometric reference weight (kg)
    vcPerKg: 0.38,            // Central plasma-equilibrating E2 volume (L/kg)
    vpPerKg: 0.78,            // Peripheral tissue E2 volume (L/kg; Vss = 1.16 L/kg ~ Progynova SmPC 1 L/kg)
    qPerKg: 0.52,             // Inter-compartmental distribution clearance at refWeightKg (L/h/kg)
    clBasePerKg: 0.80,        // Systemic E2 plasma MCR at refWeightKg & default e2_kClear (L/h/kg; ~56 L/h at 70 kg)
    defaultE2Clear: 0.41,     // Reference engine e2_kClear (h^-1)
    vRefPerKg: 2.0,           // Reference engine Vd (CorePK.vdPerKG = 2.0 L/kg)
    e2ToE1Share: 0.56,        // Fraction of central E2 clearance entering reversible E1 pool
    e1TurnoverH: Math.LN2,    // E1 pool turnover rate at refWeightKg (h^-1; base t1/2 = 1 h)
    e1ReturnShare: 0.075,     // E1 -> E2 share before sensitivity scaling (col sum < 1 up to strength = 3)
    e1ToConjShare: 0.65,      // E1 -> E1S / enterohepatic conjugate pool share
    conjReturnShare: 0.30,    // E1S / enterohepatic conjugate -> E1 share before sensitivity scaling
    oralDirectFraction: 0.42, // Direct portal E2 share of e2_oral_bio; rest of oral exposure arises from E1/E1S/EHR return
    firstPassE1Share: 0.048,  // Share of non-direct swallowed dose entering E1 pool
    firstPassConjShare: 0.52, // Share of non-direct swallowed dose entering E1S / enterohepatic conjugate pool
    kaFastE2: 2.20,           // Uncoated/film-coated E2 rapid mucosal permeation (h^-1; Tmax ~ 23 min)
    kaFastEV: 1.65,           // Buccal/sublingual EV mucosal permeation before esterase cleavage (h^-1; Tmax ~ 46 min)
    kHydEV: 4.2,              // Peripheral plasma BChE / RBC / vascular EV esterase cleavage (h^-1; t1/2 ~ 10 min)
    kLagGut: 0.35,            // Swallowed GI transit / gastric emptying lag rate (h^-1)
    kaGutE2: 0.18,            // Swallowed E2 intestinal absorption rate (h^-1)
    kaGutEV: 0.13,            // Swallowed EV intestinal absorption rate (h^-1; fasting Tmax ~ 8.0 h)
    fMaxMuc: 0.095,           // Saturating physiological ceiling for unesterified/hemihydrate E2 mucosal bioavailability
    theta50: 0.13,            // Half-saturation hold parameter theta
    evMucosalFactor: 0.74,    // Buccal-leaning EV coating/solubility discount vs uncoated/film-coated E2 (~35% vs ~45% transmucosal)
});

export type Estrogen4cAmounts = readonly [number, number, number, number]; // A2p, A2c, A1, AS
export type Estrogen4cMatrix = readonly [
    Estrogen4cAmounts,
    Estrogen4cAmounts,
    Estrogen4cAmounts,
    Estrogen4cAmounts,
];

/**
 * Saturating mucosal bioavailability fraction f_muc(theta) in [0, fMaxMuc).
 * Preserves theta = 0 -> 0 (pure swallowed) and bounds prolonged hold times
 * rather than extrapolating linearly toward 100% mucosal absorption.
 * Sugar-coated EV tablets apply evMucosalFactor to reflect slower oral dissolution.
 */
export function sublingual4cExpMucosalFraction(theta: number, isEV: boolean = false): number {
    if (!Number.isFinite(theta) || theta <= 0) return 0;
    const clamped = Math.min(1, theta);
    const base = ESTROGEN_4C_EXP_PARAMS.fMaxMuc * (clamped / (clamped + ESTROGEN_4C_EXP_PARAMS.theta50));
    return isEV ? base * ESTROGEN_4C_EXP_PARAMS.evMucosalFactor : base;
}

/**
 * First-pass partition of the swallowed E2-equivalent fraction into
 * [direct portal E2, E1 pool, E1S + enterohepatic conjugate reservoir].
 * Total input never exceeds e2EquivalentDose across oralBio in [0, 1].
 */
export function swallowed4cExpInput(oralBio: number, e2EquivalentDose: number): EstrogenAmounts {
    const p = ESTROGEN_4C_EXP_PARAMS;
    const clampedOral = Number.isFinite(oralBio) ? Math.min(1, Math.max(0, oralBio)) : 0;
    const directE2 = p.oralDirectFraction * clampedOral;
    const remaining = 1 - directE2;
    return [
        directE2 * e2EquivalentDose,
        p.firstPassE1Share * remaining * e2EquivalentDose,
        p.firstPassConjShare * remaining * e2EquivalentDose,
    ];
}

/**
 * Exact, cancellation-free convolution of a 2-stage sequential first-order
 * input (k1 -> k2) with an eigenmode decay exp(-decay * t).
 * Equals k1 * k2 * int_0^t int_0^s exp(-k1*(s-u)) exp(-k2*u) exp(-decay*(t-s)) du ds.
 */
export function sequentialAbsorptionKernel(t: number, k1: number, k2: number, decay: number): number {
    if (!(t > 0) || !(k1 > 0) || !(k2 > 0) || !(decay >= 0)) return 0;
    const r = [k1, k2, decay].sort((a, b) => a - b);
    const r0 = r[0], r1 = r[1], r2 = r[2];
    const u = r1 - r0;
    const v = r2 - r0;

    let integral: number;
    if (v * t < 1e-2) {
        // All three rates are near-coincident on [0, t]: exact bivariate Taylor series.
        let acc = 0;
        let term = 0.5 * t * t;
        for (let m = 0; m <= 12; m++) {
            let sym = 0;
            let uPow = 1;
            for (let i = 0; i <= m; i++) {
                sym += uPow * Math.pow(v, m - i);
                uPow *= u;
            }
            acc += term * sym;
            term *= (-t) / (m + 3);
        }
        integral = Math.exp(-r0 * t) * acc;
    } else if ((v - u) * t < 1e-2) {
        // Upper pair (r1, r2) is close on [0, t]: center around mean m = (u + v) / 2.
        const m = 0.5 * (u + v);
        const d = 0.5 * (v - u);
        const mt = m * t;
        const phi0 = mt < 1e-4
            ? t * t * (0.5 - mt / 3 + (mt * mt) / 8 - (mt * mt * mt) / 30)
            : (1 - (1 + mt) * Math.exp(-mt)) / (m * m);
        const int3 = mt < 0.05
            ? Math.pow(t, 4) * (0.25 - mt / 5 + (mt * mt) / 12 - (mt * mt * mt) / 42)
            : (6 - Math.exp(-mt) * (6 + 6 * mt + 3 * mt * mt + mt * mt * mt)) / Math.pow(m, 4);
        integral = Math.exp(-r0 * t) * (phi0 + ((d * d) / 6) * int3);
    } else {
        const g = (x: number): number => {
            const xt = x * t;
            return xt < 1e-4
                ? t * (1 - 0.5 * xt + (xt * xt) / 6 - (xt * xt * xt) / 24)
                : -Math.expm1(-xt) / x;
        };
        integral = Math.exp(-r0 * t) * (g(u) - g(v)) / (v - u);
    }

    return Math.max(0, k1 * k2 * integral);
}

// Jacobi diagonalization of a real symmetric 4x4 matrix.
function symmetricEigen4(input: number[][]): { rates: number[]; vectors: number[][] } {
    const a = input.map(row => [...row]);
    const u = [
        [1, 0, 0, 0],
        [0, 1, 0, 0],
        [0, 0, 1, 0],
        [0, 0, 0, 1],
    ];
    for (let sweep = 0; sweep < 50; sweep++) {
        let p = 0, q = 1, maxVal = 0;
        for (let i = 0; i < 4; i++) {
            for (let j = i + 1; j < 4; j++) {
                if (Math.abs(a[i][j]) > maxVal) {
                    maxVal = Math.abs(a[i][j]);
                    p = i;
                    q = j;
                }
            }
        }
        const diagMax = Math.max(...a.map((row, i) => Math.abs(row[i])));
        if (maxVal <= 1e-14 * diagMax) break;
        const angle = 0.5 * Math.atan2(2 * a[p][q], a[q][q] - a[p][p]);
        const c = Math.cos(angle);
        const s = Math.sin(angle);
        const app = a[p][p], aqq = a[q][q], apq = a[p][q];
        a[p][p] = c * c * app - 2 * s * c * apq + s * s * aqq;
        a[q][q] = s * s * app + 2 * s * c * apq + c * c * aqq;
        a[p][q] = a[q][p] = 0;
        for (let k = 0; k < 4; k++) {
            if (k !== p && k !== q) {
                const akp = a[k][p], akq = a[k][q];
                a[k][p] = a[p][k] = c * akp - s * akq;
                a[k][q] = a[q][k] = s * akp + c * akq;
            }
            const ukp = u[k][p], ukq = u[k][q];
            u[k][p] = c * ukp - s * ukq;
            u[k][q] = s * ukp + c * ukq;
        }
    }
    return { rates: a.map((row, i) => -row[i]), vectors: u };
}

export interface Estrogen4cExpProfile {
    /** 4x4 generator on [A2p, A2c, A1, AS]^T. */
    readonly matrix: Estrogen4cMatrix;
    /** Active eigenmode decay rates governing long-tail lifetime. */
    readonly decayRates: readonly number[];
    /** Compile one sublingual dose into elapsedH -> engine-normalized E2 amount (mg at 2.0 L/kg ref). */
    compileSublingualE2(isEV: boolean, fastDoseE2Eq: number, slowInput: EstrogenAmounts): (elapsedH: number) => number;
    /** Exact integral over [0, infinity) of engine-normalized E2 amount (mg*h). */
    integratedCentralE2(fastDoseE2Eq: number, slowInput: EstrogenAmounts): number;
}

const profiles4c = new Map<string, Estrogen4cExpProfile>();

export function getEstrogen4cExpProfile(
    e2DisappearanceH: number,
    returnStrength: number,
    sulfateHalfLifeH: number,
    bodyWeightKG: number = ESTROGEN_4C_EXP_PARAMS.refWeightKg,
): Estrogen4cExpProfile {
    if (!(e2DisappearanceH > 0) || !Number.isFinite(e2DisappearanceH) ||
        !Number.isFinite(returnStrength) || returnStrength < 0 || returnStrength > 3 ||
        !Number.isFinite(sulfateHalfLifeH) || sulfateHalfLifeH < 4 || sulfateHalfLifeH > 36 ||
        !Number.isFinite(bodyWeightKG) || !(bodyWeightKG > 0)) {
        throw new RangeError('Invalid 4hcEXP estrogen profile');
    }
    const key = `${e2DisappearanceH}/${returnStrength}/${sulfateHalfLifeH}/${bodyWeightKG}`;
    const existing = profiles4c.get(key);
    if (existing) return existing;

    const p = ESTROGEN_4C_EXP_PARAMS;
    // Allometric scaling: CL, Q ~ W^0.75 while Vc, Vp ~ W^1.0 => rate constants ~ (W / W_ref)^(-0.25).
    const alloRate = Math.pow(bodyWeightKG / p.refWeightKg, -0.25);
    const clPerKgAtRef = p.clBasePerKg * (e2DisappearanceH / p.defaultE2Clear);
    const kel = (clPerKgAtRef / p.vcPerKg) * alloRate;
    const kcp = (p.qPerKg / p.vcPerKg) * alloRate;
    const kpc = (p.qPerKg / p.vpPerKg) * alloRate;
    const e1Turnover = p.e1TurnoverH * alloRate;
    const kc1 = p.e2ToE1Share * kel;
    const k1c = p.e1ReturnShare * e1Turnover * returnStrength;
    const k1s = p.e1ToConjShare * e1Turnover;
    const sulfateOut = (Math.LN2 / sulfateHalfLifeH) * alloRate;
    const ks1 = p.conjReturnShare * sulfateOut * returnStrength;
    const outputScale = p.vRefPerKg / p.vcPerKg;

    const matrix: Estrogen4cMatrix = [
        [-kpc, kcp, 0, 0],
        [kpc, -(kel + kcp), k1c, 0],
        [0, kc1, -e1Turnover, ks1],
        [0, 0, k1s, -sulfateOut],
    ];

    let profile: Estrogen4cExpProfile;
    if (returnStrength === 0 || k1c <= 0 || ks1 <= 0) {
        // Without E1/E1S return, A2p <-> A2c forms a closed 2x2 symmetric subsystem.
        const trace = kpc + kel + kcp;
        const det = kpc * kel;
        const disc = Math.sqrt(Math.max(0, trace * trace - 4 * det));
        const rates = [0.5 * (trace + disc), 0.5 * (trace - disc)];
        const off = Math.sqrt(kcp * kpc);
        const modeWeights = rates.map(lam => {
            const norm = Math.hypot(off, kpc - lam);
            const u2c = norm > 0 ? (kpc - lam) / norm : 1;
            return u2c * u2c;
        });
        profile = {
            matrix,
            decayRates: rates,
            compileSublingualE2: (isEV, fastDoseE2Eq, slowInput) => {
                const slowE2 = slowInput[0];
                const kaGut = isEV ? p.kaGutEV : p.kaGutE2;
                return t => {
                    if (!(t > 0)) return 0;
                    let a2c = 0;
                    for (let j = 0; j < 2; j++) {
                        const lam = rates[j];
                        const fastK = fastDoseE2Eq > 0
                            ? (isEV
                                ? sequentialAbsorptionKernel(t, p.kaFastEV, p.kHydEV, lam)
                                : estrogenAbsorptionKernel(t, p.kaFastE2, lam))
                            : 0;
                        const slowK = slowE2 > 0
                            ? sequentialAbsorptionKernel(t, p.kLagGut, kaGut, lam)
                            : 0;
                        a2c += modeWeights[j] * (fastDoseE2Eq * fastK + slowE2 * slowK);
                    }
                    return Math.max(0, a2c * outputScale);
                };
            },
            integratedCentralE2: (fastDoseE2Eq, slowInput) => {
                const area = modeWeights.reduce((sum, w, j) => sum + w / rates[j], 0);
                return (fastDoseE2Eq + slowInput[0]) * area * outputScale;
            },
        };
    } else {
        // Similarity D normalized at index 1 (d[1] = 1 for A2c) so (e^{Mt} x)_1 reads directly.
        const d12 = Math.sqrt(kc1 / k1c);
        const d = [
            Math.sqrt(kcp / kpc),
            1,
            d12,
            d12 * Math.sqrt(k1s / ks1),
        ];
        const { rates, vectors: u } = symmetricEigen4([
            [-kpc, Math.sqrt(kcp * kpc), 0, 0],
            [Math.sqrt(kcp * kpc), -(kel + kcp), Math.sqrt(kc1 * k1c), 0],
            [0, Math.sqrt(kc1 * k1c), -e1Turnover, Math.sqrt(k1s * ks1)],
            [0, 0, Math.sqrt(k1s * ks1), -sulfateOut],
        ]);
        if (rates.some(rate => !(rate > 0) || !Number.isFinite(rate))) {
            throw new RangeError('4hcEXP estrogen network must be dissipative');
        }
        profile = {
            matrix,
            decayRates: rates,
            compileSublingualE2: (isEV, fastDoseE2Eq, slowInput) => {
                const kaGut = isEV ? p.kaGutEV : p.kaGutE2;
                const fastCoeffs = rates.map((_, j) => {
                    const u2c = u[1][j];
                    return fastDoseE2Eq * u2c * u2c;
                });
                const slowCoeffs = rates.map((_, j) => {
                    const u2c = u[1][j];
                    return u2c * (
                        u[1][j] * slowInput[0] / d[1] +
                        u[2][j] * slowInput[1] / d[2] +
                        u[3][j] * slowInput[2] / d[3]
                    );
                });
                return t => {
                    if (!(t > 0)) return 0;
                    let a2c = 0;
                    for (let j = 0; j < 4; j++) {
                        const lam = rates[j];
                        const fastK = fastDoseE2Eq > 0
                            ? (isEV
                                ? sequentialAbsorptionKernel(t, p.kaFastEV, p.kHydEV, lam)
                                : estrogenAbsorptionKernel(t, p.kaFastE2, lam))
                            : 0;
                        const slowK = sequentialAbsorptionKernel(t, p.kLagGut, kaGut, lam);
                        a2c += fastCoeffs[j] * fastK + slowCoeffs[j] * slowK;
                    }
                    return Math.max(0, a2c * outputScale);
                };
            },
            integratedCentralE2: (fastDoseE2Eq, slowInput) => {
                let area = 0;
                for (let j = 0; j < 4; j++) {
                    const u2c = u[1][j];
                    const fastCoeff = fastDoseE2Eq * u2c * u2c;
                    const slowCoeff = u2c * (
                        u[1][j] * slowInput[0] / d[1] +
                        u[2][j] * slowInput[1] / d[2] +
                        u[3][j] * slowInput[2] / d[3]
                    );
                    area += (fastCoeff + slowCoeff) / rates[j];
                }
                return area * outputScale;
            },
        };
    }

    if (profiles4c.size >= 24) profiles4c.delete(profiles4c.keys().next().value!);
    profiles4c.set(key, profile);
    return profile;
}
