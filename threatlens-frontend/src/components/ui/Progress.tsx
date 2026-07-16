import * as ProgressPrimitive from "@radix-ui/react-progress";
import { cn } from "@/lib/utils";

export function Progress({
  value,
  className,
  indicatorColorVar = "var(--color-accent)",
}: {
  value: number;
  className?: string;
  indicatorColorVar?: string;
}) {
  return (
    <ProgressPrimitive.Root
      className={cn("relative h-2 w-full overflow-hidden rounded-full bg-white/[0.06]", className)}
    >
      <ProgressPrimitive.Indicator
        className="h-full rounded-full transition-transform duration-500 ease-out"
        style={{
          transform: `translateX(-${100 - Math.min(100, Math.max(0, value))}%)`,
          backgroundColor: indicatorColorVar,
        }}
      />
    </ProgressPrimitive.Root>
  );
}
