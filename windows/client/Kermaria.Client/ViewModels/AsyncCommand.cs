using System.Windows.Input;

namespace Kermaria.Client.ViewModels;

public sealed class AsyncCommand : ICommand
{
    readonly Func<Task> action;
    readonly Func<bool> canExecute;
    bool running;
    public AsyncCommand(Func<Task> action, Func<bool> canExecute) { this.action = action; this.canExecute = canExecute; }
    public event EventHandler? CanExecuteChanged;
    public bool CanExecute(object? parameter) => !running && canExecute();
    public async void Execute(object? parameter) => await ExecuteAsync();
    public async Task ExecuteAsync()
    {
        if (!CanExecute(null)) return;
        running = true; RaiseCanExecuteChanged();
        try { await action(); }
        finally { running = false; RaiseCanExecuteChanged(); }
    }
    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed class RelayCommand(Action action) : ICommand
{
    public event EventHandler? CanExecuteChanged { add { } remove { } }
    public bool CanExecute(object? parameter) => true;
    public void Execute(object? parameter) => action();
}
