using AppDB.Models.DtoAndViewModels.AuthService.ViewModels;
using Microsoft.AspNetCore.Components.Authorization;
using System.Security.Claims;

namespace AppView.Services
{
    public class CustomAuthenticationStateProvider : AuthenticationStateProvider
    {
        private readonly IApiService _apiService;

        public CustomAuthenticationStateProvider(IApiService apiService)
        {
            _apiService = apiService;
        }

        public override async Task<AuthenticationState> GetAuthenticationStateAsync()
        {
           
            var token = await _apiService.GetTokenAsync();
            var userInfo = await _apiService.GetUserInfoAsync();

            if (string.IsNullOrEmpty(token) || userInfo == null)
            {
                
                return new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity()));
            }

            
            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.NameIdentifier, userInfo.Id.ToString()),
                new Claim(ClaimTypes.Name, userInfo.Username ?? ""),
                new Claim(ClaimTypes.GivenName, userInfo.FullName ?? ""),
                new Claim(ClaimTypes.Email, userInfo.Email ?? ""),
                new Claim(ClaimTypes.Role, userInfo.RoleName ?? "User"),
                new Claim("UserId", userInfo.Id.ToString()),
                new Claim("RoleId", userInfo.RoleId.ToString()),
                new Claim("Phone", userInfo.Phone ?? ""),
                new Claim("Address", userInfo.Address ?? "")
            };

            var identity = new ClaimsIdentity(claims, "jwt");
            var principal = new ClaimsPrincipal(identity);
            return new AuthenticationState(principal);
        }

        
        public async Task SignInAsync()
        {
            var stateTask = GetAuthenticationStateAsync(); 
            NotifyAuthenticationStateChanged(stateTask);
            await stateTask; 
        }

        public async Task SignOutAsync()
        {
            await _apiService.ClearTokenAsync();
            await _apiService.ClearUserInfoAsync();

            var anon = Task.FromResult(new AuthenticationState(
                new ClaimsPrincipal(new ClaimsIdentity())
            ));
            NotifyAuthenticationStateChanged(anon);
            await anon;
        }
    }
}
