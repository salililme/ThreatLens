import * as React from "react";
import { cn } from "@/lib/utils";

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, ...props }, ref) => {
    return (
      <input
        ref={ref}
        className={cn(
          "h-11 w-full rounded-[12px] border border-[var(--color-border-strong)] bg-[var(--color-bg-alt)] px-3.5 text-[13.5px] text-[var(--color-text)] placeholder:text-[var(--color-text-faint)]",
          "outline-none transition-colors focus-visible:border-[var(--color-accent)]",
          "disabled:cursor-not-allowed disabled:opacity-50",
          className
        )}
        {...props}
      />
    );
  }
);
Input.displayName = "Input";
