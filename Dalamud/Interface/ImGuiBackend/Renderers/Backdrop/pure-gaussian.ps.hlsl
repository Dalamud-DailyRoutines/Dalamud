// Two-pass separable Gaussian blur pixel shader for D3D11/ImGui backdrop effects.
// Pass 1 sets g_direction = (1, 0) and g_applyMask = 0.0 into a temp texture.
// Pass 2 sets g_direction = (0, 1) and g_applyMask = 1.0 to composite the SDF-masked rect.

cbuffer GaussianCB : register(b0)
{
    float2 g_texelSize;
    float2 g_direction;
    float4 g_rectUV;
    float g_rounding;
    float g_sigma;
    float g_applyMask;
    float g_corners;
};

Texture2D t_source : register(t0);
SamplerState s_clamp : register(s0);

float roundedBoxSDF(float2 p, float2 halfSize, float radius)
{
    uint corner = (p.y < 0 ? 1u : 4u) * (p.x < 0 ? 1u : 2u);
    radius = ((uint)g_corners & corner) ? min(radius, min(halfSize.x, halfSize.y)) : 0;
    float2 q = abs(p) - halfSize + radius;
    return length(max(q, 0.0f)) + min(max(q.x, q.y), 0.0f) - radius;
}

float gaussianWeight(float x, float sigma)
{
    return exp(-(x * x) / (2.0f * sigma * sigma));
}

float4 ps_main(float4 svpos : SV_Position, float2 uv : TEXCOORD0) : SV_TARGET
{
    float alpha = 1.0f;
    if (g_applyMask > 0.5f)
    {
        float2 resolution = 1.0f / g_texelSize;
        float2 rectMin = g_rectUV.xy * resolution;
        float2 rectMax = g_rectUV.zw * resolution;
        float2 halfSize = (rectMax - rectMin) * 0.5f;
        float2 rectCenter = rectMin + halfSize;

        float sdf = roundedBoxSDF(svpos.xy - rectCenter, halfSize, g_rounding);
        alpha = 1.0f - saturate(sdf + 0.5f);
        if (alpha <= 0.0f)
            discard;
    }

    const int Radius = 12;
    float sigma = max(g_sigma, 0.25f);
    float3 acc = 0.0f;
    float weightSum = 0.0f;

    [unroll]
    for (int i = -Radius; i <= Radius; i++)
    {
        float w = gaussianWeight((float)i, sigma);
        acc += t_source.SampleLevel(s_clamp, uv + g_direction * g_texelSize * (float)i, 0).rgb * w;
        weightSum += w;
    }

    return float4(acc / weightSum, alpha);
}
