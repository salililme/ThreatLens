import { Skeleton } from "@/components/ui/Skeleton";
import { Card } from "@/components/ui/Card";

export function DashboardSkeleton() {
  return (
    <div className="flex flex-col gap-6 p-6 lg:p-8">
      <Skeleton className="h-[168px] w-full" />
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <Skeleton key={i} className="h-[76px] w-full" />
        ))}
      </div>
      <Skeleton className="h-[140px] w-full" />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <Skeleton className="h-[280px] w-full" />
        </Card>
        <Skeleton className="h-[280px] w-full" />
      </div>
    </div>
  );
}
