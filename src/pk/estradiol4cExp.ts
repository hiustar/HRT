import {
    ESTROGEN_METABOLITE_PRIORS,
    estrogenAbsorptionKernel,
    type EstrogenAmounts,
} from './estradiolMetabolites';

/**
 * 4hcEXP: experimental 4-compartment physiological sublingual estradiol PK model.
 *
 * State vector (in mg E2 molar equivalents, ordered as a reversible tridiagonal chain):
 *   x = [A2p, A2c, A1, AS]^T
 *   - A2p: peripheral tissue E2 compartment (Vp = 1.45 L/kg)
 *   - A2c: central serum/plasma-equilibrating E2 compartment (Vc = 0.85 L/kg)
 *   - A1:  estrone (E1) reversible metabolic pool
 *   - AS:  estrone sulfate (E1S) slow reservoir pool
 *
 * Literature grounding:
 *   - Two-compartment E2 distribution + clearance (~1.15 L/h/kg): Kuhl 2005,
 *     Kuhnz et al. 1993/1999, White et al. 1998, Ginsburg et al. 1998.
 *   - Sublingual mucosal spike vs swallowed GI transit & first-pass E1/E1S:
 *     Burnier et al. 1981, Price et al. 1997, Pines et al. 1999, Doll et al. 2022,
 *     Longcope et al. 1985, Ruder et al. 1972, Düsterberg / Progynova SmPC.
 *
 * This is an experimental literature-informed approximation, NOT a population-PK
 * fit to individual dense clinical time-series data. See docs/sublingual-model-review.md.
 */

export const ESTROGEN_4C_EXP_PARAMS = Object.freeze({
    vcPerKg: 0.85,        // Central E2 equilibration volume (L/kg)
    vpPerKg: 1.45,        // Peripheral tissue E2 volume (L/kg)
    qPerKg: 1.60,         // Inter-compartmental distribution clearance (L/h/kg)
    clBasePerKg: 1.15,    // Systemic E2 metabolic clearance at default e2_kClear (L/h/kg)
    defaultE2Clear: 0.41, // Reference engine e2_kClear (h^-1)
    vRefPerKg: 2.0,       // Reference engine Vd (CorePK.vdPerKG = 2.0 L/kg)
    kaFastE2: 2.2,        // Unesterified E2 sublingual dissolution/mucosal permeation (h^-1)
    kaFastEV: 1.9,        // EV tablet mucosal permeation before rapid esterase cleavage (h^-1)
    kHydEV: 4.2,          // Rapid mucosal/vascular EV esterase hydrolysis (h^-1, t1/2 ~ 10 min)
    kLagGut: 0.65,        // Swallowed GI transit / gastric emptying lag rate (h^-1)
    kaGut: 0.24,          // Swallowed intestinal absorption rate (h^-1)
    fMaxMuc: 0.105,       // Saturating physiological ceiling for net mucosal bioavailability
    theta50: 0.13,        // Half-saturation hold parameter theta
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
 */
export function sublingual4cExpMucosalFraction(theta: number): number {
    if (!Number.isFinite(theta) || theta <= 0) return 0;
    const clamped = Math.min(1, theta);
    return ESTROGEN_4C_EXP_PARAMS.fMaxMuc * (clamped / (clamped + ESTROGEN_4C_EXP_PARAMS.theta50));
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
): Estrogen4cExpProfile {
    if (!(e2DisappearanceH > 0) || !Number.isFinite(e2DisappearanceH) ||
        !Number.isFinite(returnStrength) || returnStrength < 0 || returnStrength > 3 ||
        !Number.isFinite(sulfateHalfLifeH) || sulfateHalfLifeH < 4 || sulfateHalfLifeH > 36) {
        throw new RangeError('Invalid 4hcEXP estrogen profile');
    }
    const key = `${e2DisappearanceH}/${returnStrength}/${sulfateHalfLifeH}`;
    const existing = profiles4c.get(key);
    if (existing) return existing;

    const p = ESTROGEN_4C_EXP_PARAMS;
    const prior = ESTROGEN_METABOLITE_PRIORS;
    const clPerKg = p.clBasePerKg * (e2DisappearanceH / p.defaultE2Clear);
    const kel = clPerKg / p.vcPerKg;
    const kcp = p.qPerKg / p.vcPerKg;
    const kpc = p.qPerKg / p.vpPerKg;
    const kc1 = prior.e2ToE1Share * kel;
    const k1c = prior.e1ReturnShare * prior.e1TurnoverH * returnStrength;
    const k1s = prior.e1ToSulfateShare * prior.e1TurnoverH;
    const sulfateOut = Math.LN2 / sulfateHalfLifeH;
    const ks1 = prior.sulfateReturnShare * sulfateOut * returnStrength;
    const outputScale = p.vRefPerKg / p.vcPerKg;

    const matrix: Estrogen4cMatrix = [
        [-kpc, kcp, 0, 0],
        [kpc, -(kel + kcp), k1c, 0],
        [0, kc1, -prior.e1TurnoverH, ks1],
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
                            ? sequentialAbsorptionKernel(t, p.kLagGut, p.kaGut, lam)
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
            [0, Math.sqrt(kc1 * k1c), -prior.e1TurnoverH, Math.sqrt(k1s * ks1)],
            [0, 0, Math.sqrt(k1s * ks1), -sulfateOut],
        ]);
        if (rates.some(rate => !(rate > 0) || !Number.isFinite(rate))) {
            throw new RangeError('4hcEXP estrogen network must be dissipative');
        }
        profile = {
            matrix,
            decayRates: rates,
            compileSublingualE2: (isEV, fastDoseE2Eq, slowInput) => {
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
                        const slowK = sequentialAbsorptionKernel(t, p.kLagGut, p.kaGut, lam);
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
