cbuffer LiquidGlassCB : register(b0)
{
    // xy = render-target size, zw = glass rectangle minimum
    float4 ScreenRect;
    // xy = glass rectangle maximum, zw = mouse position
    float4 RectMouse;
    // x = corner radius, y = refraction px, z = chroma px, w = edge width px
    float4 Shape;
    // x = time, y = hover amount, z = glow strength, w = glow radius px
    float4 Animation;
    float4 GlowColor;
    // x = material id, y = liquid warp px, z = tint strength
    float4 Material;
    float4 TintColor;
};

Texture2D Backdrop : register(t0);
SamplerState LinearClamp : register(s0);

struct VSOut
{
    float4 Position : SV_Position;
    float2 UV : TEXCOORD0;
};

// Keep this identical to kawase-upsample-composite mask. Using a superellipse
// leaves visible corner regions outside the circular blur mask.
float SdRoundedBox(float2 p, float2 halfSize, float radius)
{
    float2 q = abs(p) - halfSize + radius;
    return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - radius;
}

float LensProfile(float normalizedDepth)
{
    // Ported from liquidGlassV2Clear/Tinted; strongest near edge, 1.0 at center.
    return 1.0 - 2.3 * pow(5.2 * 2.718281828, -6.9 * normalizedDepth - 0.7);
}

float4 PSMain(VSOut input) : SV_Target
{
    float2 pixel = input.Position.xy;
    float2 rectMin = ScreenRect.zw;
    float2 rectMax = RectMouse.xy;
    float2 size = max(rectMax - rectMin, 2.0);
    float2 centre = (rectMin + rectMax) * 0.5;
    float2 halfSize = size * 0.5;
    float2 local = pixel - centre;

    float d = SdRoundedBox(local, halfSize, Shape.x);
    float coverage = 1.0 - saturate(d + 0.5);
    if (coverage <= 0.001)
        discard;

    const float normalStep = 1.25;
    float dx = SdRoundedBox(local + float2(normalStep, 0.0), halfSize, Shape.x)
             - SdRoundedBox(local - float2(normalStep, 0.0), halfSize, Shape.x);
    float dy = SdRoundedBox(local + float2(0.0, normalStep), halfSize, Shape.x)
             - SdRoundedBox(local - float2(0.0, normalStep), halfSize, Shape.x);
    float2 normal = normalize(float2(dx, dy) + 0.00001);

    float minHalfSize = max(min(halfSize.x, halfSize.y), 1.0);
    float innerDepth = saturate(-d / minHalfSize);
    // Scale the optical band down for compact controls so short pills avoid lensing.
    float edgeWidth = min(Shape.w, max(4.0, minHalfSize * 0.55));
    float edge = saturate(1.0 - smoothstep(0.0, edgeWidth, -d));
    float edgeCurve = edge * edge * (3.0 - 2.0 * edge);

    // Simplified liquidDX11 bevel model using SDF normal tilt near the rim.
    float materialAmount = saturate(Material.x / 3.0);
    float bevelWidth = clamp(minHalfSize * lerp(0.10, 0.28, materialAmount), 4.0, 20.0);
    float bevel = saturate(1.0 - smoothstep(0.0, bevelWidth, -d));
    float bevelSlope = bevel * bevel;
    float3 surfaceNormal = normalize(float3(normal * bevelSlope * 2.1, 1.0));
    float fresnel = pow(saturate(1.0 - surfaceNormal.z), 1.7);

    float lensScale = pow(max(LensProfile(innerDepth), 0.001), 1.18);
    float2 lensPixel = centre + local * lensScale;

    // Low-frequency wave gives the glass a liquid response without grain.
    float2 wave = float2(
        sin(pixel.y * 0.018 + Animation.x * 0.72) + 0.45 * sin(pixel.y * 0.041 - Animation.x * 0.43),
        cos(pixel.x * 0.016 + Animation.x * 0.61) + 0.45 * cos(pixel.x * 0.037 + Animation.x * 0.39));
    float2 samplePixel = lensPixel + normal * edgeCurve * Shape.y + wave * Material.y * (0.18 + 0.82 * edge);
    float2 sampleUV = saturate(samplePixel / ScreenRect.xy);

    float2 chromaOffset = normal * edgeCurve * Shape.z / ScreenRect.xy;
    float3 glass;
    glass.r = Backdrop.SampleLevel(LinearClamp, saturate(sampleUV + chromaOffset), 0).r;
    glass.g = Backdrop.SampleLevel(LinearClamp, sampleUV, 0).g;
    glass.b = Backdrop.SampleLevel(LinearClamp, saturate(sampleUV - chromaOffset), 0).b;

    glass = lerp(glass, TintColor.rgb, saturate(Material.z * TintColor.a));

    float2 mouseDelta = pixel - RectMouse.zw;
    float glowRadius = max(Animation.w, 1.0);
    float mouseGlow = exp(-dot(mouseDelta, mouseDelta) / (glowRadius * glowRadius));
    float pulse = 0.78 + 0.22 * sin(Animation.x * 2.15);
    float phase = pixel.x * 0.007 - pixel.y * 0.005 + Animation.x * 0.55;
    float3 secondGlow = GlowColor.bgr;
    float3 breathingColor = lerp(GlowColor.rgb, secondGlow, 0.5 + 0.5 * sin(phase));
    glass += breathingColor * mouseGlow * Animation.y * Animation.z * pulse * (0.28 + 0.72 * edge);

    float2 lightDirection = normalize(float2(-0.72, -0.69));
    float directional = 0.5 + 0.5 * dot(normal, lightDirection);
    float3 lightVector = normalize(float3(lightDirection * 0.9, 0.78));
    float3 halfVector = normalize(lightVector + float3(0.0, 0.0, 1.0));
    float specular = pow(saturate(dot(surfaceNormal, halfVector)), 30.0)
                   * bevel * lerp(0.08, 0.16, materialAmount);
    float fresnelLip = fresnel * lerp(0.12, 0.22, directional);
    float sheenField = pow(saturate(0.5 + 0.5 * dot(local / halfSize, lightDirection)), 3.0);
    float sheen = sheenField * bevel * lerp(0.018, 0.045, materialAmount);
    float innerShadow = fresnel * saturate(-dot(normal, lightDirection))
                      * lerp(0.045, 0.10, materialAmount);
    glass += (fresnelLip + specular + sheen).xxx;
    glass -= innerShadow.xxx;

    return float4(saturate(glass), coverage);
}
