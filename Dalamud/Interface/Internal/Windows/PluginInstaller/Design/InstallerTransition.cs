using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Design;

/// <summary>
/// 单个数值的缓动过渡。中途改变目标时从当前值继续，不会跳变；
/// 用户开启“减少动画”后，下一次推进即到达目标。
/// </summary>
/// <param name="seconds">过渡时长。</param>
/// <param name="value">初始值。</param>
internal sealed class InstallerTransition
(
    float seconds,
    float value = 0f
)
{
    private float from = value;
    private float elapsed;

    /// <summary>
    /// Gets 当前值。
    /// </summary>
    public float Value { get; private set; } = value;

    /// <summary>
    /// Gets 目标值。
    /// </summary>
    public float Target { get; private set; } = value;

    /// <summary>
    /// Gets a value indicating whether 过渡尚未到达目标。
    /// </summary>
    public bool IsRunning { get; private set; }

    /// <summary>
    /// Gets 缓动后的进度，范围 0 至 1；未在过渡时为 1。
    /// </summary>
    public float Progress { get; private set; } = 1f;

    /// <summary>
    /// 立即停在指定值。
    /// </summary>
    /// <param name="target">目标值。</param>
    public void Snap(float target)
    {
        this.Value     = this.Target = target;
        this.Progress  = 1f;
        this.IsRunning = false;
    }

    /// <summary>
    /// 从指定值开始过渡。
    /// </summary>
    /// <param name="start">起始值。</param>
    /// <param name="target">目标值。</param>
    public void Start(float start, float target)
    {
        this.from      = this.Value = start;
        this.Target    = target;
        this.elapsed   = 0f;
        this.Progress  = 0f;
        this.IsRunning = true;
    }

    /// <summary>
    /// 目标变化时从当前值重新开始，并推进一帧。每帧最多调用一次。
    /// </summary>
    /// <param name="target">目标值。</param>
    /// <returns>推进后的当前值。</returns>
    public float MoveTo(float target)
    {
        if (!target.Equals(this.Target))
            this.Start(this.Value, target);
        return this.Advance();
    }

    /// <summary>
    /// 推进一帧。每帧最多调用一次。
    /// </summary>
    /// <returns>推进后的当前值。</returns>
    public float Advance()
    {
        if (!this.IsRunning)
            return this.Value;

        this.elapsed += MathF.Min(ImGui.GetIO().DeltaTime, MAX_STEP_SECONDS);

        if (this.elapsed >= seconds || (Service<DalamudConfiguration>.Get().ReduceMotions ?? false))
        {
            this.Snap(this.Target);
            return this.Value;
        }

        this.Progress = 1f - MathF.Pow(1f - (this.elapsed / seconds), 3f);
        this.Value    = float.Lerp(this.from, this.Target, this.Progress);
        return this.Value;
    }

    #region 常量

    // 首次绘制详情等耗时较长的帧不应让过渡直接跳到结尾
    private const float MAX_STEP_SECONDS = 0.05f;

    #endregion
}
